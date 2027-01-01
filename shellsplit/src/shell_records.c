#include "shell_records.h"
#include "shell_ascii.h"
#include "shell_builtin_internal.h"
#include "shell_depgraph_internal.h"
#include "shell_netstring.h"
#include "shell_record_array_internal.h"
#include <string.h>

shell_record_status_t shell_record_domain(shell_record_bytes_t input,
                                          unsigned char delimiter,
                                          shell_record_domain_t *out) {
  if (input.length > SHELL_RECORD_INPUT_LIMIT)
    return SHELL_RECORD_LIMITED;
  shell_record_domain_t d = {.input = input, .delimiter = delimiter};
  size_t at = 0;
  while (at < input.length) {
    if (d.count == SHELL_RECORD_LIMIT)
      return SHELL_RECORD_LIMITED;
    const char *hit = memchr(input.data + at, delimiter, input.length - at);
    at = hit ? (size_t)(hit - input.data) + 1u : input.length;
    d.end[d.count++] = at;
    d.partial = !hit;
  }
  *out = d;
  return SHELL_RECORD_OK;
}

shell_record_status_t shell_record_open(shell_record_table_t *table,
                                        unsigned fd,
                                        shell_record_bytes_t input) {
  if (fd >= SHELL_RECORD_DESCRIPTORS)
    return SHELL_RECORD_UNKNOWN;
  if (table->count == SHELL_RECORD_OPENS ||
      input.length > SHELL_RECORD_INPUT_LIMIT)
    return SHELL_RECORD_LIMITED;
  table->opens[table->count] = (shell_record_open_t){.input = input};
  table->fd[fd] = ++table->count;
  return SHELL_RECORD_OK;
}
shell_record_status_t shell_record_duplicate(shell_record_table_t *table,
                                             unsigned dst, unsigned src,
                                             bool move) {
  if (dst >= SHELL_RECORD_DESCRIPTORS || src >= SHELL_RECORD_DESCRIPTORS ||
      !table->fd[src] || (move && dst == src))
    return SHELL_RECORD_UNKNOWN;
  table->fd[dst] = table->fd[src];
  if (move)
    table->fd[src] = 0;
  return SHELL_RECORD_OK;
}
shell_record_status_t shell_record_close(shell_record_table_t *table,
                                         unsigned fd) {
  if (fd >= SHELL_RECORD_DESCRIPTORS)
    return SHELL_RECORD_UNKNOWN;
  table->fd[fd] = 0;
  return SHELL_RECORD_OK;
}

static shell_record_status_t
read_transfer(shell_record_table_t *table, unsigned fd,
              const shell_dep_literal_read_request_t *request, const char *ifs,
              size_t length, const shell_dep_read_target_index_t *targets,
              shell_record_read_t *out) {
  if (fd >= SHELL_RECORD_DESCRIPTORS || !table->fd[fd])
    return SHELL_RECORD_UNKNOWN;
  unsigned id = table->fd[fd];
  shell_record_open_t *open = &table->opens[id - 1u];
  shell_record_read_t r = {.identity = id, .begin = open->offset};
  shell_dep_literal_read_step_t step;
  if (!shell_dep_literal_read_counted_fields_step(
          open->input.length ? open->input.data : "", open->input.length,
          open->offset, request, ifs, length, targets, &step, &r.assigned))
    return SHELL_RECORD_UNKNOWN;
  r.end = step.next;
  r.status = step.terminated ? 0u : 1u;
  open->offset = r.end;
  *out = r;
  return SHELL_RECORD_OK;
}
shell_record_status_t shell_record_read(shell_record_table_t *table,
                                        unsigned fd, unsigned char delimiter,
                                        shell_record_read_t *out) {
  const shell_dep_literal_read_request_t request = {
      .delimiter = delimiter,
      .raw = true,
      .character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX};
  const shell_dep_read_target_index_t target = {.implicit = true};
  return read_transfer(table, fd, &request, "", 0, &target, out);
}

shell_record_status_t shell_record_assign(shell_record_table_t *table,
                                          unsigned fd,
                                          const shell_record_reader_t *reader,
                                          shell_record_read_t *out) {
  if (reader->target_count > SHELL_DEP_MAX_TOKENS ||
      reader->ifs.length > SHELL_RECORD_INPUT_LIMIT)
    return SHELL_RECORD_LIMITED;
  shell_dep_read_target_index_t targets = {.implicit = !reader->target_count,
                                           .count =
                                               (uint16_t)reader->target_count};
  for (unsigned i = 0; i < reader->target_count; ++i)
    targets.tokens[i] = (uint8_t)i;
  const shell_dep_literal_read_request_t request = {
      .delimiter = reader->delimiter,
      .raw = reader->raw,
      .character_mode = reader->character_mode,
      .count_selected = reader->counted,
      .count = reader->count,
      .ignore_delimiter = reader->exact};
  return read_transfer(table, fd, &request,
                       reader->ifs.length ? reader->ifs.data : "",
                       reader->ifs.length, &targets, out);
}

shell_record_status_t shell_record_branch(const shell_record_read_t *read,
                                          shell_record_guard_t guard,
                                          shell_record_branch_t *out) {
  if (guard.recover && guard.field >= read->assigned.count)
    return SHELL_RECORD_UNKNOWN;
  shell_record_branch_t branch = {.status = read->status};
  if (read->status && guard.recover) {
    branch.tested = true;
    branch.status = read->assigned.fields[guard.field].length ? 0u : 1u;
  }
  branch.enter = branch.status == 0;
  *out = branch;
  return SHELL_RECORD_OK;
}

static shell_record_status_t route_map(const shell_record_table_t *table,
                                       const shell_record_redirect_t *actions,
                                       size_t count,
                                       unsigned map[SHELL_RECORD_DESCRIPTORS]) {
  if (count > SHELL_DEP_MAX_TOKENS)
    return SHELL_RECORD_LIMITED;
  memcpy(map, table->fd, sizeof table->fd);
  for (size_t i = 0; i < count; ++i) {
    const shell_record_redirect_t *a = actions + i;
    if (a->dst >= SHELL_RECORD_DESCRIPTORS)
      return SHELL_RECORD_UNKNOWN;
    switch (a->kind) {
    case SHELL_RECORD_DUP:
    case SHELL_RECORD_MOVE:
      if (a->src >= SHELL_RECORD_DESCRIPTORS || !map[a->src] ||
          (a->kind == SHELL_RECORD_MOVE && a->src == a->dst))
        return SHELL_RECORD_UNKNOWN;
      map[a->dst] = map[a->src];
      if (a->kind == SHELL_RECORD_MOVE)
        map[a->src] = 0;
      break;
    case SHELL_RECORD_CLOSE:
      map[a->dst] = 0;
      break;
    case SHELL_RECORD_FRESH:
      if (a->input.length > SHELL_RECORD_INPUT_LIMIT)
        return SHELL_RECORD_LIMITED;
      map[a->dst] = SHELL_RECORD_OPENS + 1u + (unsigned)i;
      break;
    default:
      return SHELL_RECORD_UNKNOWN;
    }
  }
  return SHELL_RECORD_OK;
}
shell_record_status_t shell_record_route(const shell_record_table_t *table,
                                         unsigned fd,
                                         const shell_record_redirect_t *actions,
                                         size_t count,
                                         shell_record_route_t *out) {

  if (fd >= SHELL_RECORD_DESCRIPTORS)
    return SHELL_RECORD_UNKNOWN;
  unsigned id = table->fd[fd];
  if (count) {
    unsigned map[SHELL_RECORD_DESCRIPTORS];
    shell_record_status_t st = route_map(table, actions, count, map);
    if (st != SHELL_RECORD_OK)
      return st;
    id = map[fd];
    if (id > SHELL_RECORD_OPENS) {
      *out = (shell_record_route_t){
          .input = actions[id - SHELL_RECORD_OPENS - 1u].input};
      return SHELL_RECORD_OK;
    }
  }
  if (!id)
    return SHELL_RECORD_UNKNOWN;
  const shell_record_open_t *o = table->opens + id - 1u;
  *out = (shell_record_route_t){id, o->input, o->offset};
  return SHELL_RECORD_OK;
}

shell_record_status_t
shell_record_consume(shell_record_table_t *table, unsigned fd,
                     const shell_record_redirect_t *actions, size_t count,
                     unsigned char delimiter, unsigned demand,
                     shell_record_consumption_t *out) {
  shell_record_route_t r;
  shell_record_status_t status =
      shell_record_route(table, fd, actions, count, &r);
  if (status != SHELL_RECORD_OK)
    return status;
  shell_record_consumption_t obs = {
      .identity = r.identity, .begin = r.offset, .end = r.offset};
  while (obs.records < demand && obs.end < r.input.length) {
    if (obs.records == SHELL_RECORD_LIMIT)
      return SHELL_RECORD_LIMITED;
    const char *hit =
        memchr(r.input.data + obs.end, delimiter, r.input.length - obs.end);
    obs.partial = !hit;
    obs.end = hit ? (size_t)(hit - r.input.data) + 1u : r.input.length;
    ++obs.records;
  }
  obs.short_input = obs.records < demand;
  if (r.identity)
    table->opens[r.identity - 1u].offset = obs.end;
  *out = obs;
  return SHELL_RECORD_OK;
}

shell_record_status_t
shell_record_consume_bytes(shell_record_table_t *table, unsigned fd,
                           const shell_record_redirect_t *actions, size_t count,
                           size_t demand, shell_record_consumption_t *out) {
  shell_record_route_t r;
  shell_record_status_t status =
      shell_record_route(table, fd, actions, count, &r);
  if (status != SHELL_RECORD_OK)
    return status;
  size_t available = r.input.length - r.offset,
         take = demand < available ? demand : available;
  *out = (shell_record_consumption_t){.identity = r.identity,
                                      .begin = r.offset,
                                      .end = r.offset + take,
                                      .short_input = take < demand};
  if (r.identity)
    table->opens[r.identity - 1u].offset = out->end;
  return SHELL_RECORD_OK;
}
bool shell_record_identify(const shell_record_domain_t *d, size_t begin,
                           size_t end, unsigned *index) {
  unsigned lo = 0, hi = d->count;
  while (lo < hi) {
    unsigned mid = lo + (hi - lo) / 2u;
    if (d->end[mid] <= begin)
      lo = mid + 1;
    else
      hi = mid;
  }
  if (lo == d->count || (lo ? d->end[lo - 1u] : 0u) != begin ||
      d->end[lo] != end)
    return false;
  *index = lo;
  return true;
}

shell_record_status_t shell_record_walk(shell_record_table_t *table,
                                        const shell_record_loop_t *loop,
                                        shell_record_body_fn body,
                                        void *context,
                                        shell_record_summary_t *out) {
  shell_record_table_t state = *table;
  shell_record_summary_t s = {.result = {.known = true}};
  for (;;) {
    shell_record_status_t st =
        shell_record_assign(&state, loop->fd, &loop->reader, &s.last);
    if (st != SHELL_RECORD_OK)
      return st;
    ++s.guards;
    st = shell_record_branch(&s.last, loop->guard, &s.branch);
    if (st != SHELL_RECORD_OK)
      return st;
    if (!s.branch.enter)
      break;
    if (s.iterations == SHELL_RECORD_LIMIT)
      return SHELL_RECORD_LIMITED;
    shell_record_effect_t effect = {0};
    st = body(s.iterations, &s.last, &s.branch, &effect, context);
    if (st != SHELL_RECORD_OK)
      return st;
    shell_record_consumption_t e = {0};
    switch (effect.mode) {
    case SHELL_RECORD_PASSIVE: {
      if (effect.action_count) {
        shell_record_route_t route;
        st = shell_record_route(&state, effect.fd, effect.actions,
                                effect.action_count, &route);
      }
      break;
    }
    case SHELL_RECORD_TAKE_RECORDS:
      st = shell_record_consume(&state, effect.fd, effect.actions,
                                effect.action_count, effect.delimiter,
                                effect.demand, &e);
      break;
    case SHELL_RECORD_TAKE_BYTES:
      st = shell_record_consume_bytes(&state, effect.fd, effect.actions,
                                      effect.action_count, effect.demand, &e);
      break;
    default:
      return SHELL_RECORD_UNKNOWN;
    }
    if (st != SHELL_RECORD_OK)
      return st;
    if (e.identity == s.last.identity)
      s.shared_bytes += e.end - e.begin;
    else
      s.private_bytes += e.end - e.begin;
    s.short_reads += e.short_input;
    s.result = effect.result;
    ++s.iterations;
    if (effect.transfer == SHELL_RECORD_CONTINUE ||
        effect.transfer == SHELL_RECORD_BREAK)
      s.result = (shell_record_result_t){.known = true};
    if (effect.transfer == SHELL_RECORD_BREAK ||
        effect.transfer == SHELL_RECORD_RETURN) {
      s.exit = effect.transfer;
      break;
    }
    if (effect.transfer != SHELL_RECORD_NEXT &&
        effect.transfer != SHELL_RECORD_CONTINUE)
      return SHELL_RECORD_UNKNOWN;
    if (state.opens[s.last.identity - 1u].offset == s.last.begin)
      return SHELL_RECORD_UNKNOWN;
  }
  *table = state;
  *out = s;
  return SHELL_RECORD_OK;
}

typedef struct {
  const shell_record_domain_t *domain;
  shell_record_body_fn body;
  void *context;
  shell_record_coverage_t *result;
  unsigned cursor;
} coverage_ctx_t;
static shell_record_status_t coverage_body(unsigned n,
                                           const shell_record_read_t *r,
                                           const shell_record_branch_t *branch,
                                           shell_record_effect_t *effect,
                                           void *opaque) {
  coverage_ctx_t *ctx = opaque;
  unsigned index;
  if (shell_record_identify(ctx->domain, r->begin, r->end, &index))
    ctx->result->visited |= UINT64_C(1) << index;
  else {
    ++ctx->result->unaligned;
    /* Guard extents are monotonic: never rewind the physical search for a
     * later overlapping fragment. */
    while (ctx->cursor < ctx->domain->count &&
           ctx->domain->end[ctx->cursor] <= r->begin)
      ++ctx->cursor;
    for (unsigned j = ctx->cursor;
         j < ctx->domain->count && (j ? ctx->domain->end[j - 1u] : 0) < r->end;
         ++j)
      if (r->begin < r->end)
        ctx->result->overlap |= UINT64_C(1) << j;
  }
  return ctx->body(n, r, branch, effect, ctx->context);
}
shell_record_status_t
shell_record_cover(shell_record_table_t *table, const shell_record_loop_t *loop,
                   unsigned char delimiter, shell_record_body_fn body,
                   void *context, shell_record_coverage_t *out) {
  shell_record_route_t route;
  shell_record_status_t st =
      shell_record_route(table, loop->fd, NULL, 0, &route);
  if (st != SHELL_RECORD_OK)
    return st;
  shell_record_domain_t d;
  st = shell_record_domain(route.input, delimiter, &d);
  if (st != SHELL_RECORD_OK)
    return st;
  shell_record_coverage_t result = {.records = d.count, .partial = d.partial};
  coverage_ctx_t ctx = {&d, body, context, &result, 0};
  st = shell_record_walk(table, loop, coverage_body, &ctx, &result.summary);
  if (st != SHELL_RECORD_OK)
    return st;
  uint64_t all = d.count == 64 ? UINT64_MAX : (UINT64_C(1) << d.count) - 1u;
  result.missing = all & ~result.visited;
  *out = result;
  return SHELL_RECORD_OK;
}

shell_record_witness_t
shell_record_first_gap(const shell_record_domain_t *d,
                       const shell_record_coverage_t *coverage) {
  shell_record_witness_t w = {0};
  if (!coverage->missing)
    return w;
  unsigned j = 0;
  while (!(coverage->missing & (UINT64_C(1) << j)))
    ++j;
  w.index = j;
  w.begin = j ? d->end[j - 1u] : 0;
  w.end = d->end[j];
  w.unterminated = d->partial && j + 1u == d->count;
  const shell_record_summary_t *s = &coverage->summary;
  w.kind = SHELL_RECORD_NOT_VISITED;
  if (s->exit == SHELL_RECORD_NEXT && s->last.begin == w.begin &&
      s->last.end == w.end)
    w.kind = SHELL_RECORD_STOPPED_GUARD;
  else if (coverage->overlap & (UINT64_C(1) << j))
    w.kind = SHELL_RECORD_PARTIAL_OVERLAP;
  return w;
}

static bool inline_blank(char c) { return c == ' ' || c == '\t'; }
static shell_record_bytes_t trimmed(const char *s, size_t n, bool list) {
  while (n && (inline_blank(*s) || *s == '\n')) {
    ++s;
    --n;
  }
  while (n && (inline_blank(s[n - 1u]) || s[n - 1u] == '\n'))
    --n;
  if (list && n && s[n - 1u] == ';')
    --n;
  while (n && inline_blank(s[n - 1u]))
    --n;
  return (shell_record_bytes_t){s, n};
}
shell_record_status_t shell_record_frame(const char *source, size_t length,
                                         shell_record_frame_t *out) {
  if (length > SHELL_RECORD_INPUT_LIMIT)
    return SHELL_RECORD_LIMITED;
  shell_loop_span_t span;
  size_t count;
  bool doc;
  if (shell_tokenizer_analysis_spans(source, length, &span, 1, &count, &doc,
                                     true) != SHELL_OK ||
      count != 1 || doc || span.kind != SHELL_LOOP_WHILE ||
      trimmed(source, span.start, false).length)
    return SHELL_RECORD_UNKNOWN;
  shell_record_frame_t f = {
      trimmed(source + span.guard_start, span.guard_end - span.guard_start,
              true),
      trimmed(source + span.body_start, span.body_end - span.body_start, true),
      trimmed(source + span.end, length - span.end, true)};
  if (!f.guard.length || !f.body.length || !f.tail.length ||
      (f.tail.data[0] != '<' &&
       !(f.tail.length > 1u &&
         shell_ascii_digit((unsigned char)f.tail.data[0]) &&
         f.tail.data[1] == '<')))
    return SHELL_RECORD_UNKNOWN;
  *out = f;
  return SHELL_RECORD_OK;
}

static bool equal_bytes(shell_record_bytes_t a, shell_record_bytes_t b) {
  return a.length == b.length &&
         (!a.length || !memcmp(a.data, b.data, a.length));
}
static bool literal_path(shell_record_bytes_t b) {
  if (!b.length)
    return false;
  for (size_t i = 0; i < b.length; ++i) {
    unsigned char x = (unsigned char)b.data[i];
    if (!shell_ascii_alnum(x) && x != '_' && x != '.' && x != '/' && x != '-' &&
        x != '+')
      return false;
  }
  return true;
}
shell_record_status_t shell_record_bind_file(shell_record_bytes_t tail,
                                             const shell_record_file_t *files,
                                             size_t count,
                                             shell_record_redirect_t *out) {
  if (count > SHELL_DEP_MAX_TOKENS || tail.length > SHELL_RECORD_INPUT_LIMIT)
    return SHELL_RECORD_LIMITED;
  unsigned fd = 0;
  size_t p = 0;
  if (tail.length && shell_ascii_digit((unsigned char)tail.data[0]))
    fd = (unsigned)(tail.data[p++] - '0');
  if (p >= tail.length || tail.data[p++] != '<')
    return SHELL_RECORD_UNKNOWN;
  while (p < tail.length && inline_blank(tail.data[p]))
    ++p;
  shell_record_bytes_t path = {tail.data + p, tail.length - p};
  if (!literal_path(path))
    return SHELL_RECORD_UNKNOWN;
  const shell_record_file_t *found = NULL;
  for (size_t i = 0; i < count; ++i)
    if (equal_bytes(path, files[i].path)) {
      if (found)
        return SHELL_RECORD_UNKNOWN;
      found = files + i;
    }
  if (!found)
    return SHELL_RECORD_UNKNOWN;
  if (found->input.length > SHELL_RECORD_INPUT_LIMIT)
    return SHELL_RECORD_LIMITED;
  *out = (shell_record_redirect_t){.kind = SHELL_RECORD_FRESH,
                                   .dst = fd,
                                   .input = found->input,
                                   .path = path};
  return SHELL_RECORD_OK;
}

static bool ordinary_identifier(shell_record_bytes_t b) {
  if (!b.length || shell_ascii_digit((unsigned char)b.data[0]))
    return false;
  for (size_t i = 0; i < b.length; ++i)
    if (b.data[i] != '_' && !shell_ascii_alnum((unsigned char)b.data[i]))
      return false;
  return shell_builtin_plain_scalar_name(b.data, b.length);
}
static bool take_word(shell_record_bytes_t *rest, shell_record_bytes_t *out) {
  if (!rest->length)
    return false;
  size_t n = 0;
  while (n < rest->length && !inline_blank(rest->data[n]))
    ++n;
  *out = (shell_record_bytes_t){rest->data, n};
  while (n < rest->length && inline_blank(rest->data[n]))
    ++n;
  rest->data += n;
  rest->length -= n;
  return out->length != 0;
}
static bool is_word(shell_record_bytes_t word, const char *name) {
  return equal_bytes(word, (shell_record_bytes_t){name, strlen(name)});
}
/* Whole ordinary scalar reference. No quote concatenation, indirect
 * evaluation, substring, or default-value operation. */
static bool scalar_word(shell_record_bytes_t w, shell_record_bytes_t name,
                        bool require_quotes) {
  if (w.length >= 2 && w.data[0] == '"' && w.data[w.length - 1] == '"') {
    ++w.data;
    w.length -= 2;
  } else if (require_quotes)
    return false;
  if (w.length < 2 || *w.data != '$')
    return false;
  ++w.data;
  --w.length;
  if (w.length >= 2 && *w.data == '{' && w.data[w.length - 1] == '}') {
    ++w.data;
    w.length -= 2;
  }
  return equal_bytes(w, name);
}
static bool selected_field(const shell_record_guard_plan_t *plan,
                           shell_record_bytes_t word, bool quoted,
                           unsigned *field) {
  unsigned i = plan->loop.reader.target_count;
  if (!i)
    i = 1;
  while (i) {
    --i;
    if (scalar_word(word, plan->targets[i], quoted)) {
      *field = i;
      return true;
    }
  }
  return false;
}
shell_record_status_t shell_record_guard_plan(shell_record_bytes_t guard,
                                              const shell_record_entry_t *entry,
                                              shell_record_guard_plan_t *out) {
  return shell_record_activation_guard(guard, entry, out, NULL);
}
shell_record_status_t
shell_record_activation_guard(shell_record_bytes_t guard,
                              const shell_record_entry_t *entry,
                              shell_record_guard_plan_t *out, bool *array) {
  shell_record_bytes_t target = {0};
  bool vector = false;
  if (guard.length > SHELL_RECORD_INPUT_LIMIT)
    return SHELL_RECORD_LIMITED;
  shell_record_bytes_t word;
  if (!entry->ordinary_targets)
    return SHELL_RECORD_UNKNOWN;
  bool quoted = array && guard.length >= 6u && !memcmp(guard.data, "IFS=", 4) &&
                (guard.data[4] == '\'' || guard.data[4] == '"');
  if (quoted) {
    size_t stop = 5;
    while (stop < guard.length && guard.data[stop] != guard.data[4])
      ++stop;
    if (stop + 1u >= guard.length || !inline_blank(guard.data[stop + 1u]))
      return SHELL_RECORD_UNKNOWN;
    word = (shell_record_bytes_t){guard.data, stop + 1u};
    ++stop;
    while (stop < guard.length && inline_blank(guard.data[stop]))
      ++stop;
    guard.data += stop;
    guard.length -= stop;
  } else if (!take_word(&guard, &word))
    return SHELL_RECORD_UNKNOWN;
  shell_record_bytes_t ifs = entry->ifs;
  bool temporary = word.length >= 4u && !memcmp(word.data, "IFS=", 4u);
  if (temporary) {
    ifs = (shell_record_bytes_t){word.data + 4u, word.length - 4u};
    if (quoted) {
      ++ifs.data;
      ifs.length -= 2u;
    }
    /* A removed quote pair is never syntax a second time. Preserve
     * literal separators for the locale-aware field decoder. */
    if (!quoted && (is_word(ifs, "''") || is_word(ifs, "\"\"")))
      ifs.length = 0;
    for (size_t j = 0; j < ifs.length; j++) {
      unsigned char ch = (unsigned char)ifs.data[j];
      if (!quoted) {
        if (!shell_ascii_in(":,._-", ch))
          return SHELL_RECORD_UNKNOWN;
      } else if (!ch ||
                 (word.data[4] == '"' && (ch == '$' || ch == '\\' || ch == 96)))
        return SHELL_RECORD_UNKNOWN;
    }
    if (!take_word(&guard, &word))
      return SHELL_RECORD_UNKNOWN;
  }
  if (!is_word(word, "read"))
    return SHELL_RECORD_UNKNOWN;
  shell_record_bytes_t options[SHELL_DEP_MAX_TOKENS];
  unsigned n = 0;
  bool recover = false;
  shell_record_bytes_t selection = {0};
  while (take_word(&guard, &word)) {
    if (is_word(word, "||")) {
      if (!take_word(&guard, &word) || !is_word(word, "[[") ||
          !take_word(&guard, &word) || !is_word(word, "-n") ||
          !take_word(&guard, &selection) || !take_word(&guard, &word) ||
          !is_word(word, "]]") || guard.length)
        return SHELL_RECORD_UNKNOWN;
      recover = true;
      break;
    }
    if (n == SHELL_DEP_MAX_TOKENS)
      return SHELL_RECORD_LIMITED;
    options[n++] = word;
  }
  /* Separate option values from targets before considering the last
   * word. In read -d x, x is the delimiter, not a destination. */
  unsigned first = 0;
  while (first < n && options[first].data[0] == '-') {
    shell_record_bytes_t option = options[first++];
    if (array && option.length >= 2u &&
        (option.data[1] == 'a' ||
         (option.length >= 3u && option.data[1] == 'r' &&
          option.data[2] == 'a'))) {
      if (vector || recover)
        return SHELL_RECORD_UNKNOWN;
      vector = true;
      bool raw = option.data[1] == 'r';
      size_t head = raw ? 3u : 2u;
      unsigned dst = first - 1u;
      if (option.length == head) {
        if (first == n)
          return SHELL_RECORD_UNKNOWN;
        target = options[first++];
      } else
        target =
            (shell_record_bytes_t){option.data + head, option.length - head};
      if (raw)
        options[dst++] = (shell_record_bytes_t){"-r", 2};
      memmove(options + dst, options + first, (n - first) * sizeof *options);
      n -= first - dst;
      first = dst;
      continue;
    }
    if (is_word(option, "--"))
      break;
    if (is_word(option, "-u") || is_word(option, "-d") ||
        is_word(option, "-n") || is_word(option, "-N")) {
      if (first == n)
        return SHELL_RECORD_UNKNOWN;
      ++first;
    } else if (!is_word(option, "-r"))
      return SHELL_RECORD_UNKNOWN;
  }
  if (vector) {
    if (first != n || n == SHELL_DEP_MAX_TOKENS)
      return SHELL_RECORD_UNKNOWN;
    options[n++] = target;
  }
  bool implicit = first == n;
  if (!implicit && !temporary && !entry->known_ifs)
    return SHELL_RECORD_UNKNOWN;
  shell_record_guard_plan_t plan = {0};
  unsigned destinations = n - first;
  if (implicit)
    plan.targets[0] = (shell_record_bytes_t){"REPLY", 5};
  for (unsigned i = 0; i < destinations; ++i) {
    if (!ordinary_identifier(options[first + i]))
      return SHELL_RECORD_UNKNOWN;
    plan.targets[i] = options[first + i];
  }
  /* Descriptor options are framing-neutral. Remove only complete option
   * pairs in the option prefix, not a delimiter, target or data word. */
  n = 0;
  bool bound_fd = false;
  for (unsigned i = 0; i < first; ++i) {
    if (is_word(options[i], "-u")) {
      shell_record_bytes_t fd = options[++i];
      if (bound_fd || fd.length != 1u ||
          !shell_ascii_digit((unsigned char)fd.data[0]))
        return SHELL_RECORD_UNKNOWN;
      bound_fd = true;
      plan.loop.fd = (unsigned)(fd.data[0] - '0');
    } else {
      bool pair = is_word(options[i], "-n") || is_word(options[i], "-N") ||
                  is_word(options[i], "-d");
      options[n++] = options[i];
      if (pair)
        options[n++] = options[++i];
    }
  }
  const char *args[SHELL_DEP_MAX_TOKENS] = {0};
  uint32_t widths[SHELL_DEP_MAX_TOKENS] = {0};
  bool counted = false, delimited = false;
  for (unsigned i = 0; i < n; ++i) {
    if (is_word(options[i], "-d")) {
      if (delimited || i + 1u >= n)
        return SHELL_RECORD_UNKNOWN;
      delimited = true;
      args[i] = options[i].data;
      widths[i] = (uint32_t)options[i].length;
      shell_record_bytes_t d = options[++i];
      if (!is_word(d, "''") && !is_word(d, "\"\"") &&
          !(d.length == 1u && (shell_ascii_alnum((unsigned char)*d.data) ||
                               shell_ascii_in(":,._-/", *d.data))))
        return SHELL_RECORD_UNKNOWN;
    } else if (is_word(options[i], "-n") || is_word(options[i], "-N")) {
      if (counted || i + 1u >= n)
        return SHELL_RECORD_UNKNOWN;
      counted = true;
      args[i] = options[i].data;
      widths[i] = (uint32_t)options[i].length;
      shell_record_bytes_t number = options[++i];
      if (number.length > 9u || number.data[0] == '0')
        return SHELL_RECORD_UNKNOWN;
      for (size_t j = 0; j < number.length; ++j)
        if (!shell_ascii_digit((unsigned char)number.data[j]))
          return SHELL_RECORD_UNKNOWN;
    } else if (!is_word(options[i], "-r") && !is_word(options[i], "--"))
      return SHELL_RECORD_UNKNOWN;
    args[i] = options[i].data;
    widths[i] = (uint32_t)options[i].length;
  }
  if (counted && delimited)
    return SHELL_RECORD_UNKNOWN;
  shell_dep_literal_read_request_t q;
  if (!shell_dep_literal_read_request_decode(args, widths, n,
                                             entry->character_mode, &q))
    return SHELL_RECORD_UNKNOWN;
  if (q.ignore_delimiter && destinations > 1u)
    return SHELL_RECORD_UNKNOWN;
  plan.loop.reader = (shell_record_reader_t){.target_count = destinations,
                                             .ifs = ifs,
                                             .raw = q.raw,
                                             .counted = q.count_selected,
                                             .count = q.count,
                                             .exact = q.ignore_delimiter,
                                             .character_mode = q.character_mode,
                                             .delimiter = q.delimiter};
  if (recover) {
    if (!selected_field(&plan, selection, false, &plan.loop.guard.field))
      return SHELL_RECORD_UNKNOWN;
    plan.loop.guard.recover = true;
  }
  if (vector && (!q.raw || q.ignore_delimiter))
    return SHELL_RECORD_UNKNOWN;
  if (array)
    *array = vector;
  plan.temporary_ifs = temporary;
  *out = plan;
  return SHELL_RECORD_OK;
}

shell_record_status_t
shell_record_command(shell_record_bytes_t body,
                     const shell_record_guard_plan_t *plan,
                     shell_record_command_t *out) {
  if (body.length > SHELL_RECORD_INPUT_LIMIT)
    return SHELL_RECORD_LIMITED;
  shell_record_command_t cmd = {0};
  /* The admitted command grammar contains no literal semicolon in a
   * word. Validate both halves: finding a separator is not enough. */
  if (!body.length)
    return SHELL_RECORD_UNKNOWN;
  const char *separator = memchr(body.data, ';', body.length);
  if (!separator) {
    for (size_t j = 0; j + 1 < body.length; ++j) {
      char op = body.data[j];
      if ((op == '&' || op == '|') && body.data[j + 1] == op) {
        separator = body.data + j;
        cmd.conditional = true;
        cmd.on_success = op == '&';
        break;
      }
    }
  }
  if (separator) {
    size_t at = (size_t)(separator - body.data),
           width = cmd.conditional ? 2u : 1u;
    shell_record_bytes_t next =
        trimmed(separator + width, body.length - at - width, false);
    if (is_word(next, "break"))
      cmd.transfer = SHELL_RECORD_BREAK;
    else if (is_word(next, "continue"))
      cmd.transfer = SHELL_RECORD_CONTINUE;
    else
      return SHELL_RECORD_UNKNOWN;
    body = trimmed(body.data, at, false);
  }
  if (!take_word(&body, &cmd.command) || !literal_path(cmd.command) ||
      !take_word(&body, &cmd.operand))
    return SHELL_RECORD_UNKNOWN;
  if (is_word(cmd.operand, "--")) {
    cmd.marker = true;
    if (!take_word(&body, &cmd.operand))
      return SHELL_RECORD_UNKNOWN;
  }
  if (!selected_field(plan, cmd.operand, true, &cmd.field))
    return SHELL_RECORD_UNKNOWN;
  /* The tail must be validated separately before admission. Reject ordinary
   * extra arguments here, not just unrecognized operators. */
  if (body.length && body.data[0] != '<' &&
      !(body.length >= 2u && shell_ascii_digit((unsigned char)body.data[0]) &&
        body.data[1] == '<'))
    return SHELL_RECORD_UNKNOWN;
  cmd.redirects = body;
  *out = cmd;
  return SHELL_RECORD_OK;
}

shell_record_status_t shell_record_redirects(shell_record_bytes_t tail,
                                             const shell_record_file_t *files,
                                             size_t count,
                                             shell_record_redirects_t *out) {
  if (tail.length > SHELL_RECORD_INPUT_LIMIT)
    return SHELL_RECORD_LIMITED;
  shell_record_redirects_t list = {0};
  while (tail.length) {
    if (list.count == SHELL_DEP_MAX_TOKENS)
      return SHELL_RECORD_LIMITED;
    shell_record_redirect_t *a = &list.actions[list.count++];
    shell_record_bytes_t word;
    if (!take_word(&tail, &word))
      return SHELL_RECORD_UNKNOWN;
    size_t i = 0;
    if (shell_ascii_digit((unsigned char)*word.data))
      a->dst = (unsigned)(word.data[i++] - '0');
    if (i >= word.length || word.data[i++] != '<')
      return SHELL_RECORD_UNKNOWN;
    if (i < word.length && word.data[i] == '&') {
      ++i;
      if (i == word.length)
        return SHELL_RECORD_UNKNOWN;
      if (word.data[i] == '-') {
        a->kind = SHELL_RECORD_CLOSE;
        ++i;
      } else {
        if (!shell_ascii_digit((unsigned char)word.data[i]))
          return SHELL_RECORD_UNKNOWN;
        a->src = (unsigned)(word.data[i++] - '0');
        a->kind = SHELL_RECORD_DUP;
        if (i < word.length && word.data[i] == '-') {
          a->kind = SHELL_RECORD_MOVE;
          ++i;
        }
      }
      if (i != word.length)
        return SHELL_RECORD_UNKNOWN;
    } else {
      if (i == word.length) {
        shell_record_bytes_t operand;
        if (!take_word(&tail, &operand))
          return SHELL_RECORD_UNKNOWN;
        word.length = (size_t)(operand.data - word.data) + operand.length;
      }
      shell_record_status_t st = shell_record_bind_file(word, files, count, a);
      if (st != SHELL_RECORD_OK)
        return st;
    }
  }
  *out = list;
  return SHELL_RECORD_OK;
}

static shell_record_status_t
compound_inputs(shell_record_bytes_t tail, const shell_record_inputs_t *inputs,
                shell_record_table_t *table) {
  if (tail.length >= 3u && !memcmp(tail.data, "<<<", 3u)) {
    shell_dep_literal_stream_source_t frame;
    if (!shell_dep_literal_stream_source(tail.data, tail.length, 0, &frame) ||
        frame.operand_end != tail.length)
      return SHELL_RECORD_UNKNOWN;
    shell_dep_doc_t doc = {
        .kind = SHELL_DOC_HERESTRING,
        .value = tail.data + frame.operand_start,
        .value_len = (uint32_t)(frame.operand_end - frame.operand_start)};
    size_t n;
    if (!inputs->inline_storage ||
        !shell_dep_literal_stream_materialize(&doc, inputs->inline_storage,
                                              inputs->inline_capacity, &n))
      return SHELL_RECORD_LIMITED;
    return shell_record_open(table, 0,
                             (shell_record_bytes_t){inputs->inline_storage, n});
  }
  shell_record_redirects_t list;
  shell_record_status_t st =
      shell_record_redirects(tail, inputs->files, inputs->file_count, &list);
  if (st != SHELL_RECORD_OK)
    return st;
  for (unsigned i = 0; i < list.count; ++i) {
    const shell_record_redirect_t *a = &list.actions[i];
    switch (a->kind) {
    case SHELL_RECORD_FRESH:
      st = shell_record_open(table, a->dst, a->input);
      if (st == SHELL_RECORD_OK)
        table->opens[table->count - 1u].path = a->path;
      break;
    case SHELL_RECORD_CLOSE:
      st = shell_record_close(table, a->dst);
      break;
    case SHELL_RECORD_DUP:
    case SHELL_RECORD_MOVE:
      st = shell_record_duplicate(table, a->dst, a->src,
                                  a->kind == SHELL_RECORD_MOVE);
      break;
    }
    if (st != SHELL_RECORD_OK)
      return st;
  }
  return SHELL_RECORD_OK;
}
shell_record_status_t shell_record_prepare(const char *source, size_t length,
                                           const shell_record_inputs_t *inputs,
                                           shell_record_program_t *out) {
  shell_record_frame_t f;
  shell_record_program_t p = {0};
  shell_record_status_t st = shell_record_frame(source, length, &f);
  if (st != SHELL_RECORD_OK)
    return st;
  st = shell_record_guard_plan(f.guard, &inputs->entry, &p.guard);
  if (st != SHELL_RECORD_OK)
    return st;
  st = shell_record_command(f.body, &p.guard, &p.command);
  if (st != SHELL_RECORD_OK)
    return st;
  if (!equal_bytes(p.command.command, inputs->external))
    return SHELL_RECORD_UNKNOWN;
  st = compound_inputs(f.tail, inputs, &p.initial);
  if (st != SHELL_RECORD_OK)
    return st;
  p.guard_open = p.initial.fd[p.guard.loop.fd];
  if (!p.guard_open)
    return SHELL_RECORD_UNKNOWN;
  st = shell_record_redirects(p.command.redirects, inputs->files,
                              inputs->file_count, &p.redirects);
  if (st != SHELL_RECORD_OK)
    return st;
  /* A duplicate must have a source at the point where it is taken, even
   * when a later redirect would overwrite the target. */
  unsigned map[SHELL_RECORD_DESCRIPTORS];
  st = route_map(&p.initial, p.redirects.actions, p.redirects.count, map);
  if (st != SHELL_RECORD_OK)
    return st;
  for (unsigned j = 0; j < SHELL_RECORD_DESCRIPTORS; ++j)
    if (map[j] == p.guard_open)
      p.shared_inputs |= (uint16_t)(1u << j);
  *out = p;
  return SHELL_RECORD_OK;
}

typedef struct {
  const shell_record_program_t *program;
  shell_record_model_fn model;
  void *context;
} program_ctx_t;
static shell_record_status_t
reached_request(unsigned n, const shell_record_read_t *read,
                const shell_record_branch_t *branch,
                shell_record_effect_t *effect, void *opaque) {
  program_ctx_t *ctx = opaque;
  const shell_record_program_t *p = ctx->program;
  const shell_dep_read_literal_field_t *field =
      &read->assigned.fields[p->command.field];
  shell_record_request_t req = {
      .ordinal = n,
      .command = p->command.command,
      .marker = p->command.marker,
      .argument = {read->assigned.bytes + field->offset, field->length},
      .read = read,
      .branch = branch};
  shell_record_contract_t contract = {0};
  shell_record_status_t st = ctx->model(&req, &contract, ctx->context);
  if (st != SHELL_RECORD_OK)
    return st;
  shell_record_transfer_t transfer = p->command.transfer;
  if (p->command.conditional) {
    if (!contract.result.known)
      return SHELL_RECORD_UNKNOWN;
    if ((contract.result.byte == 0) != p->command.on_success)
      transfer = SHELL_RECORD_NEXT;
  }
  *effect = (shell_record_effect_t){
      .transfer = transfer,
      .mode = contract.mode,
      .fd = contract.mode == SHELL_RECORD_PASSIVE ? 0 : contract.input_fd,
      .demand = contract.demand,
      .delimiter = contract.delimiter,
      .result = contract.result,
      .actions = p->redirects.actions,
      .action_count = p->redirects.count};
  return SHELL_RECORD_OK;
}
shell_record_status_t shell_record_analyze(const shell_record_program_t *p,
                                           unsigned char delimiter,
                                           shell_record_model_fn model,
                                           void *context,
                                           shell_record_coverage_t *out) {
  shell_record_table_t table = p->initial;
  program_ctx_t ctx = {p, model, context};
  return shell_record_cover(&table, &p->guard.loop, delimiter, reached_request,
                            &ctx, out);
}

shell_record_status_t shell_record_netargv(const shell_record_request_t *r,
                                           char *buffer, size_t capacity,
                                           size_t *written) {
  size_t head, arg;
  if (shell_netstring_encoded_length(r->command.length, &head) !=
          SHELL_NETSTRING_OK ||
      shell_netstring_encoded_length(r->argument.length, &arg) !=
          SHELL_NETSTRING_OK ||
      head > SIZE_MAX - arg)
    return SHELL_RECORD_UNKNOWN;
  size_t mark = 0;
  if (r->marker &&
      (shell_netstring_encoded_length(2, &mark) != SHELL_NETSTRING_OK ||
       head + arg > SIZE_MAX - mark))
    return SHELL_RECORD_UNKNOWN;
  *written = head + arg + mark;
  if (*written > capacity)
    return SHELL_RECORD_LIMITED;
  if (shell_netstring_write(buffer, head, r->command.data, r->command.length,
                            NULL) != SHELL_NETSTRING_OK ||
      (r->marker && shell_netstring_write(buffer + head, mark, "--", 2, NULL) !=
                        SHELL_NETSTRING_OK) ||
      shell_netstring_write(buffer + head + mark, arg, r->argument.data,
                            r->argument.length, NULL) != SHELL_NETSTRING_OK)
    return SHELL_RECORD_UNKNOWN;
  return SHELL_RECORD_OK;
}
