#include "shell_activation_internal.h"
#include "shell_ascii.h"
#include "shell_builtin_internal.h"
#include "shell_netstring.h"
#include "shell_record_array_internal.h"
#include "shell_test_internal.h"
#include "shell_tokenizer_full_internal.h"
#include "shell_umask_internal.h"
#include <stdlib.h>
#include <string.h>

shell_dep_error_t shell_act_slice(shell_act_args_t args, int offset,
                                  bool limited, unsigned length,
                                  shell_act_args_t *out) {
  if (args.count > SHELL_ACT_ARGS)
    return SHELL_DEP_ETRUNC;
  if (!offset)
    return SHELL_DEP_EUNMODELED;
  int64_t first =
      offset > 0 ? (int64_t)offset - 1 : (int64_t)args.count + offset;
  if (first == -1)
    return SHELL_DEP_EUNMODELED; /* negative offset selected $0 */
  if (first < 0 || (uint64_t)first >= args.count || (limited && !length)) {
    *out = (shell_act_args_t){0};
    return SHELL_DEP_OK;
  }
  unsigned n = args.count - (unsigned)first;
  *out = (shell_act_args_t){args.fields + first,
                            limited && length < n ? length : n};
  return SHELL_DEP_OK;
}

shell_dep_error_t act_expand(const act_word_t *words, unsigned count,
                             shell_act_args_t args,
                             const shell_source_span_t *iterator,
                             act_values_t *out) {
  act_values_t v = {0};
  if (count > SHELL_ACT_ARGS)
    return SHELL_DEP_ETRUNC;
  for (unsigned i = 0; i < count; ++i) {
    const act_word_t *w = words + i;
    shell_act_args_t part = {0};
    switch (w->role) {
    case ACT_LITERAL:
      part = (shell_act_args_t){&w->bytes, 1};
      break;
    case ACT_ITERATOR:
      if (!iterator)
        return SHELL_DEP_EUNMODELED;
      part = (shell_act_args_t){iterator, 1};
      break;
    case ACT_INDEX:
      if (w->index < 1 || (unsigned)w->index > args.count)
        return SHELL_DEP_EUNMODELED;
      part = (shell_act_args_t){args.fields + w->index - 1, 1};
      break;
    case ACT_VECTOR: {
      shell_dep_error_t e =
          shell_act_slice(args, w->index, w->limited, w->length, &part);
      if (e != SHELL_DEP_OK)
        return e;
      break;
    }
    default:
      return SHELL_DEP_EUNMODELED;
    }
    if (part.count > SHELL_ACT_ARGS - v.count)
      return SHELL_DEP_ETRUNC;
    if (part.count)
      memcpy(v.fields + v.count, part.fields, part.count * sizeof *part.fields);
    v.count += part.count;
  }
  *out = v;
  return SHELL_DEP_OK;
}

static shell_dep_error_t push_call(act_stack_t *s, unsigned definition,
                                   const act_values_t *values, bool tested,
                                   bool ranked) {
  if (s->depth == SHELL_SAIR_MAX_ACTIVE_FUNCTIONS)
    return SHELL_DEP_ETRUNC;
  for (unsigned k = s->depth; k; --k) {
    const act_frame_t *prior = &s->frames[k - 1u];
    if (prior->definition != definition)
      continue;
    if (!ranked && values->count >= prior->entry_count)
      return SHELL_DEP_EUNMODELED;
    break;
  }
  act_frame_t *f = &s->frames[s->depth++];
  f->definition = definition;
  f->tested = tested;
  f->replaced = false;
  f->offset = 0;
  f->entry_count = values->count;
  memset(f->trace.rows, 0, sizeof f->trace.rows);
  memset(f->trace.suppliers, 0, sizeof f->trace.suppliers);
  f->trace.count = 0;
  f->values.count = values->count;
  memcpy(f->values.fields, values->fields,
         values->count * sizeof *values->fields);
  return SHELL_DEP_OK;
}
shell_dep_error_t act_enter(act_stack_t *s, unsigned definition,
                            const act_values_t *values, bool tested) {
  return push_call(s, definition, values, tested, false);
}
void act_leave(act_stack_t *s) { --s->depth; }

act_context_t act_context(act_link_t incoming, act_link_t following,
                          bool inherited, unsigned char previous) {
  bool run = incoming == ACT_ALWAYS || (incoming == ACT_AND && !previous) ||
             (incoming == ACT_OR && previous);
  return (act_context_t){run, inherited || following != ACT_ALWAYS};
}
act_completion_t act_complete(unsigned char raw, bool errexit, bool tested,
                              bool returning) {
  act_exit_t reason = returning                   ? ACT_RETURN
                      : raw && errexit && !tested ? ACT_ABORT
                                                  : ACT_FALLTHROUGH;
  return (act_completion_t){.byte = raw, .reason = reason};
}

shell_dep_error_t shell_act_netargv(const shell_act_request_t *r, char *bytes,
                                    size_t capacity, size_t *written) {
  size_t need = 0;
  for (unsigned i = 0; i <= r->args.count; ++i) {
    shell_source_span_t span = i ? r->args.fields[i - 1u] : r->command;
    size_t n;
    if (shell_netstring_encoded_length(span.length, &n) != SHELL_NETSTRING_OK ||
        n > SIZE_MAX - need)
      return SHELL_DEP_ETRUNC;
    need += n;
  }
  *written = need;
  if (need > capacity)
    return SHELL_DEP_ETRUNC;
  size_t at = 0;
  for (unsigned i = 0; i <= r->args.count; ++i) {
    shell_source_span_t span = i ? r->args.fields[i - 1u] : r->command;
    size_t n;
    if (shell_netstring_write(bytes + at, capacity - at, r->source + span.start,
                              span.length, &n) != SHELL_NETSTRING_OK)
      return SHELL_DEP_EUNMODELED;
    at += n;
  }
  return SHELL_DEP_OK;
}

static bool atom(const char *, shell_source_span_t) SHELL_NONNULL(1);
static bool act_directory_name(const char *s, size_t size,
                               shell_source_span_t path) {
  if (!path.length || path.start > size || path.length > size - path.start)
    return false;
  const char *v = s + path.start;
  if (*v != '/' || memchr(v, 0, path.length))
    return false;
  if (path.length == 1)
    return true;
  for (unsigned j = 1, first = 1; j <= path.length; j++) {
    if (j < path.length && v[j] != '/')
      continue;
    unsigned n = j - first;
    if (!n || (n == 1 && v[first] == '.') ||
        (n == 2 && v[first] == '.' && v[first + 1] == '.'))
      return false;
    first = j + 1;
  }
  return true;
}
static unsigned active_count(uint32_t bits);
static bool slice_decimal(const char *s, unsigned n, unsigned *cursor,
                          unsigned *out);
static bool length_compare(size_t n, act_compare_t op, unsigned limit);
static shell_dep_error_t measured(const char *, shell_source_span_t,
                                  const act_length_t *, unsigned,
                                  unsigned char *);
struct shell_act_cursor {
  unsigned offset[SHELL_ACT_FDS + ACT_STEPS + 1];
};
typedef struct act_watch {
  struct act_watch *outer;
  shell_act_iteration_t *visit;
  const shell_act_child_t *child;
  unsigned worker;
} act_watch_t;
typedef struct {
  act_watch_t *watch;
  shell_act_cursor_t *cursor;
  const act_program_t *program;
  const shell_act_child_t *child;
  const shell_act_call_t *call;
  shell_act_fds_t fds;
  const shell_act_iteration_t *iteration;
  const shell_act_decision_t *decision;
  unsigned readers, writers;
  const shell_act_stage_t *stage;
  const shell_act_case_t *dispatch;
  shell_act_model_fn model;
  void *context;
  shell_act_report_t report;
  act_stack_t stack;
  act_frame_t root;
  option_cursor_t saved_parser[SHELL_SAIR_MAX_ACTIVE_FUNCTIONS + 1];
  act_jobs_t jobs;
  struct {
    act_action_t action;
    unsigned count;
    shell_act_install_t install;
    act_registration_t slots[SHELL_ACT_ARGS];
  } registration;
  /* First terminating call owns the positional view. No subsequent
   * call can reuse this frame before the EXIT request. */
  const act_frame_t *terminal_args;
  unsigned exit_depth, exit_activation;
  unsigned reading, read_depth;
  uint32_t active_files;
  shell_act_args_t read_args;
  act_values_t *read_storage;
  bool temporary, inherited_frame;
  bool execfail;
  bool pipefail, local_pipefail[SHELL_SAIR_MAX_ACTIVE_FUNCTIONS + 1];
  unsigned mode, options;
  unsigned local_flags[SHELL_SAIR_MAX_ACTIVE_FUNCTIONS + 1];
  shell_source_span_t path;
  shell_source_span_t prefix_name, prefix_value;
  bool path_set;
  struct {
    bool declared, known;
    shell_source_span_t value;
  } saved_path[SHELL_SAIR_MAX_ACTIVE_FUNCTIONS + 1];
  /* One reusable save area. Nested asynchronous submissions are not
   * admitted; synchronous nested frames see the same worker state. */
  act_binding_t parent[ACT_OPS];
  unsigned worker;
  unsigned activations[SHELL_SAIR_MAX_ACTIVE_FUNCTIONS + 1];
} act_machine_t;
struct shell_act_environment {
  const act_machine_t *machine;
};
static void stage_masks(act_machine_t *m, const shell_act_fds_t *fds) {
  const shell_act_stage_t *stage = m->stage;
  unsigned link = (stage->identity - 1u) * SHELL_ACT_STAGES + stage->number;
  m->readers = act_pipe_mask(fds, link - 1, true);
  m->writers = act_pipe_mask(fds, link, false);
}
static shell_dep_error_t dispatch(act_machine_t *m, shell_act_request_t *r,
                                  unsigned char *raw) {
  r->products = m->program->products;
  r->mask_known = m->jobs.creation != 0;
  if (r->mask_known)
    r->mask = m->jobs.creation - 1u;
  r->cwd = m->jobs.cwd;
  if (m->program->search) {
    shell_act_search_t current = *m->program->search;
    if (r->cwd.length) {
      current.directory = r->source + r->cwd.start;
      current.directory_length = r->cwd.length;
    }
    if (m->path_set) {
      current.path = r->source + m->path.start;
      current.length = m->path.length;
    }
    shell_source_span_t head = r->image.length ? r->image : r->command;
    shell_dep_error_t st = act_resolve(&current, r->source + head.start,
                                       head.length, &r->executable);
    if (st != SHELL_DEP_OK)
      return st;
  }
  if (!m->worker && m->report.joins)
    r->join = &m->report.last_join;
  r->cursor = m->cursor;
  shell_act_environment_t view = {.machine = m};
  r->environment = &view;
  r->child = m->child;
  r->call = m->call;
  const shell_act_parse_event_t *event = &m->jobs.scanner.event;
  if (event->identity && !r->exit_action && !m->stage && !r->output &&
      event->activation == r->activation && event->worker == m->worker &&
      event->child == (m->child ? m->child->identity : 0u))
    r->parsed = event;
  r->decision = m->decision;
  r->iteration = m->iteration;
  r->dispatch = m->dispatch;
  r->stage = m->stage;
  return m->model(r, raw, m->context);
}
static bool spelling(const char *, shell_source_span_t, const char *)
    SHELL_NONNULL(1, 3);
static bool number_word(const char *, shell_source_span_t, bool, act_word_t *)
    SHELL_NONNULL(1, 4);
static bool pipeline_word(const char *, shell_source_span_t, act_op_t *)
    SHELL_NONNULL(1, 3);
static bool identifier(const char *s, shell_source_span_t n);
shell_dep_error_t shell_act_take(const shell_act_request_t *r, unsigned fd,
                                 unsigned count, shell_act_take_t *out) {
  if (!r->cursor || fd >= SHELL_ACT_FDS)
    return SHELL_DEP_EUNMODELED;
  const act_machine_t *m = r->environment->machine;
  const shell_act_inputs_t *inputs = m->program->io->inputs;
  const shell_act_fd_t *handle = r->fds->slot + fd;
  unsigned i;
  shell_dep_error_t st =
      shell_act_feed(r->source, m->program->bank_size, inputs->feeds,
                     inputs->count, handle, &i);
  if (st != SHELL_DEP_OK)
    return st;
  unsigned *at = r->cursor->offset + handle->origin;
  unsigned available = inputs->feeds[i].bytes.length - *at;
  unsigned n = available < count ? available : count;
  *out = (shell_act_take_t){.origin = handle->origin,
                            .feed = i,
                            .start = *at,
                            .next = *at + n,
                            .exhausted = n == available,
                            .short_read = n < count};
  *at += n;
  return SHELL_DEP_OK;
}
shell_dep_error_t shell_act_take_records(const shell_act_request_t *r,
                                         unsigned fd, unsigned count,
                                         unsigned char delimiter,
                                         shell_act_take_t *out) {
  shell_act_take_t start;
  shell_dep_error_t st = shell_act_take(r, fd, 0, &start);
  if (st != SHELL_DEP_OK)
    return st;
  const shell_act_feed_t *f =
      r->environment->machine->program->io->inputs->feeds + start.feed;
  const char *bytes = r->source + f->bytes.start;
  unsigned end = start.start, read = 0;
  while (read < count && end < f->bytes.length) {
    const char *stop = memchr(bytes + end, delimiter, f->bytes.length - end);
    end = stop ? (unsigned)(stop - bytes) + 1u : f->bytes.length;
    ++read;
  }
  start.next = end;
  start.exhausted = end == f->bytes.length;
  start.short_read = read < count;
  r->cursor->offset[start.origin] = end;
  *out = start;
  return SHELL_DEP_OK;
}
shell_dep_error_t shell_act_rewind(const shell_act_request_t *r, unsigned fd,
                                   bool *changed) {
  shell_act_take_t current;
  shell_dep_error_t st = shell_act_take(r, fd, 0, &current);
  if (st != SHELL_DEP_OK)
    return st;
  *changed = r->environment->machine->program->io->inputs->feeds[current.feed]
                 .seekable;
  if (*changed)
    r->cursor->offset[current.origin] = 0;
  return SHELL_DEP_OK;
}
static bool same(const char *src, shell_source_span_t a, shell_source_span_t b);
static shell_dep_error_t expansion_failure(act_machine_t *m,
                                           const act_globs_t *projection,
                                           act_completion_t *out) {
  if (!m->program->single_input || m->reading || m->program->uses_exit)
    return SHELL_DEP_EUNMODELED;
  if (m->child) {
    if (!m->report.child_glob_failures)
      m->report.child_failed_glob =
          projection->events[projection->used - 1u].pattern;
    ++m->report.child_glob_failures;
  } else if (m->worker)
    m->report.worker_glob_failures |= UINT32_C(1) << (m->worker - 1u);
  else {
    m->report.glob_failed = true;
    m->report.failed_glob = projection->events[projection->used - 1u].pattern;
  }
  *out = (act_completion_t){.byte = 1, .reason = ACT_ABORT};
  return SHELL_DEP_OK;
}
/* A multi-level transfer is consumed once per enclosing loop. */
static bool loop_done(act_completion_t *edge) {
  if (edge->reason == ACT_BREAKING || edge->reason == ACT_CONTINUING) {
    bool stop = edge->reason == ACT_BREAKING;
    if (!--edge->levels) {
      edge->reason = ACT_FALLTHROUGH;
      return stop;
    }
  }
  return false;
}
static bool known_unset(const act_machine_t *m, shell_source_span_t name) {
  const act_program_t *p = m->program;
  const act_binding_t *b = act_lookup(&m->jobs, p->source, name);
  if (b && !b->latent)
    return b->kind == ACT_BIND_UNSET;
  for (unsigned j = 0; j < p->initial_count; ++j)
    if (p->initial[j].absent && same(p->source, name, p->initial[j].name))
      return true;
  return false;
}
/* Keep precisely one source-backed nonempty segment. Never replace
 * composed bytes with an unrelated equal spelling. */
static bool scalar_format(const char *s, shell_source_span_t fmt,
                          const shell_source_span_t *fields, unsigned count,
                          shell_source_span_t *out) {
  const char *bytes = s + fmt.start;
  if (!fmt.length || memchr(bytes, '\\', fmt.length))
    return false;
  if (!memchr(bytes, '%', fmt.length)) {
    *out = fmt;
    return true;
  }
  if (fmt.length < 2 || bytes[0] != '%' || bytes[fmt.length - 1] != 's')
    return false;
  unsigned limit = UINT32_MAX;
  if (fmt.length > 2) {
    if (fmt.length == 4 && !memcmp(bytes, "%.*s", 4)) {
      if (count > 2)
        return false;
      limit = 0;
      if (count) {
        shell_source_span_t size = fields[0];
        if (!size.length || size.length > 5 ||
            (size.length > 1 && s[size.start] == '0'))
          return false;
        for (unsigned j = 0; j < size.length; j++) {
          unsigned char c = (unsigned char)s[size.start + j];
          if (!shell_ascii_digit(c))
            return false;
          limit = limit * 10u + (unsigned)(c - '0');
        }
        ++fields;
        --count;
      }
    } else {
      if (bytes[1] != '.')
        return false;
      limit = 0;
      for (unsigned j = 2; j < fmt.length - 1u; j++) {
        if (!shell_ascii_digit((unsigned char)bytes[j]) || limit > 6553u)
          return false;
        limit = limit * 10u + (unsigned)(bytes[j] - '0');
      }
    }
  }
  *out = count ? fields[0] : (shell_source_span_t){fmt.start, 0};
  out->length = 0;
  for (unsigned j = 0; j < count; j++) {
    if (!fields[j].length || !limit)
      continue;
    if (out->length)
      return false;
    *out = fields[j];
    if (out->length > limit)
      out->length = limit;
  }
  return true;
}

static void write_event(act_machine_t *m, const act_op_t *op,
                        shell_source_span_t name, shell_source_span_t format,
                        uint64_t lost, unsigned supplied) {
  if (!m->program->on_write)
    return;
  const char *s = m->program->source;
  const act_binding_t *b = act_lookup(&m->jobs, s, name);
  act_write_t event = {.name = name,
                       .site = op->site,
                       .lost = lost,
                       .format = format,
                       .value = b->value,
                       .exported = b->exported,
                       .depth = m->stack.depth,
                       .owner = b->scope,
                       .ordinal = m->report.requests};
  if (format.length && s[format.start] == '%') {
    unsigned need =
        format.length >= 4 && !memcmp(s + format.start, "%.*s", 4) ? 2u : 1u;
    event.missing = supplied < need;
  }
  m->program->on_write(m->context, s, &event);
}
/* Ordinary binding observation for frame contracts. */
static SHELL_NONNULL(1, 2, 3) void fill_event(act_machine_t *m,
                                              const act_op_t *op,
                                              const act_batch_spec_t *spec,
                                              unsigned feed, unsigned count) {
  if (!m->program->on_fill)
    return;
  const act_binding_t *b = act_lookup(&m->jobs, m->program->source, spec->head);
  act_fill_t v = {.target = spec->head,
                  .site = op->site,
                  .feed = feed,
                  .ordinal = m->report.requests,
                  .scope = b->scope,
                  .depth = m->stack.depth,
                  .first = spec->batch_origin ? spec->batch_origin - 1u : 0,
                  .count = count,
                  .population = m->jobs.arrays[b->token].count,
                  .split = spec->columns};
  m->program->on_fill(m->context, &v);
}
static void binding_event(act_machine_t *m, shell_source_span_t name) {
  for (act_watch_t *w = m->watch; w; w = w->outer) {
    shell_act_iteration_t *v = w->visit;
    if (!v->measured || w->child != m->child || w->worker != m->worker ||
        m->stage || !same(m->program->source, name, v->counter))
      continue;
    const act_binding_t *b = act_lookup(&m->jobs, m->program->source, name);
    if (!b || b->scope == v->counter_scope)
      v->counter_touched = true;
  }
  if (!m->program->on_binding || !m->call)
    return;
  const char *s = m->program->source;
  const act_binding_t *b = act_lookup(&m->jobs, s, name);
  m->program->on_binding(m->context, s, m->call, m->child, name,
                         b ? b->scope : 0);
}
typedef struct {
  const char *data;
  size_t length;
} act_field_t;
static bool test_is(act_field_t, const char *);
static shell_dep_error_t test_fields(const act_field_t *, unsigned,
                                     unsigned char *);
/* Allocate only bounded decimal scratch. Ordinary words borrow their
 * actual source bytes. Never expose a scratch offset as a field. */
static shell_dep_error_t test_words(const act_machine_t *m, const act_op_t *op,
                                    shell_act_args_t args,
                                    const shell_source_span_t *iterator,
                                    act_completion_t prior, bool fresh,
                                    unsigned *compared, unsigned char *raw) {
  const act_program_t *p = m->program;
  unsigned ordinal[SHELL_ACT_ARGS] = {0};
  act_field_t fields[SHELL_ACT_ARGS] = {0};
  act_subject_t numbers[SHELL_ACT_ARGS];
  unsigned n = 0;
  for (unsigned j = 0; j < op->count; j++) {
    act_word_t word = p->words[op->words + j];
    if (word.role == ACT_CHOICE) {
      shell_dep_error_t pick =
          act_choose(&m->jobs, p->source, word, args, &word);
      if (pick != SHELL_DEP_OK)
        return pick;
    }
    const act_binding_t *b = word.role == ACT_NAMED
                                 ? act_lookup(&m->jobs, p->source, word.bytes)
                                 : NULL;
    if (word.role == ACT_SIZE) {
      const act_array_t *map = act_array_get(&m->jobs, p->source, word.bytes);
      if (!map)
        return SHELL_DEP_EUNMODELED;
      if (n == SHELL_ACT_ARGS)
        return SHELL_DEP_ETRUNC;
      act_status_subject((unsigned char)map->count, numbers + n);
      fields[n] = (act_field_t){numbers[n].bytes, numbers[n].length};
      ++n;
      continue;
    }
    if (word.role == ACT_MEMBER) {
      if (n == SHELL_ACT_ARGS)
        return SHELL_DEP_ETRUNC;
      act_member_t v;
      int idx = word.index;
      shell_dep_error_t resolved = act_member(&m->report.last_pipeline, fresh,
                                              (unsigned)(idx < 0 ? -idx : idx),
                                              idx < 0, word.limited, &v);
      if (resolved != SHELL_DEP_OK)
        return resolved;
      ordinal[n] = v.source;
      act_status_subject(v.byte, numbers + n);
      fields[n] = (act_field_t){numbers[n].bytes, numbers[n].length};
      ++n;
      continue;
    }
    if (word.role == ACT_COUNT || word.role == ACT_RESULT ||
        (b && b->kind == ACT_BIND_RESULT)) {
      if (n == SHELL_ACT_ARGS)
        return SHELL_DEP_ETRUNC;
      ordinal[n] = word.role == ACT_RESULT  ? prior.forwarded
                   : word.role == ACT_COUNT ? 0
                                            : b->result.source;
      act_status_subject(word.role == ACT_COUNT    ? (unsigned char)args.count
                         : word.role == ACT_RESULT ? prior.byte
                                                   : b->result.byte,
                         numbers + n);
      fields[n] = (act_field_t){numbers[n].bytes, numbers[n].length};
      ++n;
      continue;
    }
    act_values_t values;
    shell_dep_error_t st = act_expand_bound(&m->jobs, p->source, &word, 1, args,
                                            iterator, &values);
    if (st != SHELL_DEP_OK)
      return st;
    if (values.count > SHELL_ACT_ARGS - n)
      return SHELL_DEP_ETRUNC;
    for (unsigned k = 0; k < values.count; k++) {
      shell_source_span_t x = values.fields[k];
      fields[n++] = (act_field_t){p->source + x.start, x.length};
    }
  }
  shell_dep_error_t status = test_fields(fields, n, raw);
  if (status == SHELL_DEP_OK && *raw != 2 && n == 3 && !ordinal[1] &&
      (!!ordinal[0] != !!ordinal[2]) &&
      (test_is(fields[1], "=") || test_is(fields[1], "==") ||
       test_is(fields[1], "!=") ||
       shell_numeric_comparison(fields[1].data, fields[1].length) !=
           SHELL_NUMERIC_NONE))
    *compared = ordinal[0] ? ordinal[0] : ordinal[2];
  return status;
}
static shell_dep_error_t
control_count(const act_machine_t *m, const act_op_t *op, shell_act_args_t args,
              const shell_source_span_t *iterator, unsigned *amount) {
  const act_program_t *p = m->program;
  act_word_t word = p->words[op->words];
  if (word.role == ACT_CHOICE) {
    shell_dep_error_t pick = act_choose(&m->jobs, p->source, word, args, &word);
    if (pick != SHELL_DEP_OK)
      return pick;
  }
  if (word.role == ACT_NAMED) {
    const act_binding_t *b = act_lookup(&m->jobs, p->source, word.bytes);
    if (b && b->kind == ACT_BIND_RESULT) {
      *amount = b->result.byte;
      return SHELL_DEP_OK;
    }
  }
  act_values_t values;
  unsigned cursor = 0;
  shell_dep_error_t st =
      act_expand_bound(&m->jobs, p->source, &word, 1, args, iterator, &values);
  if (st != SHELL_DEP_OK)
    return st;
  if (values.count != 1 ||
      !slice_decimal(p->source + values.fields[0].start,
                     values.fields[0].length, &cursor, amount) ||
      cursor != values.fields[0].length)
    return SHELL_DEP_EUNMODELED;
  return SHELL_DEP_OK;
}
static SHELL_NONNULL(1, 2, 4, 6) shell_dep_error_t
    print_stream(act_machine_t *m, const act_op_t *op, shell_act_args_t args,
                 const shell_act_fds_t *fds,
                 const shell_source_span_t *iterator, unsigned char *raw) {
  const act_program_t *p = m->program;
  if (!fds->slot[1].writable || m->worker || m->stage)
    return SHELL_DEP_EUNMODELED;
  act_globs_t projection;
  const act_frame_t *frame = m->stack.depth
                                 ? m->stack.frames + m->stack.depth - 1u
                             : p->positionals ? &m->root
                                              : NULL;
  shell_dep_error_t st =
      act_glob_args(p->source, &m->jobs, p->words + op->words, op->count, args,
                    iterator, p->directory, m->options, frame, &projection);
  if (st)
    return st;
  if (!projection.values.count || projection.failed)
    return SHELL_DEP_EUNMODELED;
  shell_act_args_t actual = {projection.values.fields, projection.values.count};
  const shell_act_row_ref_t *rows = projection.rows;
  shell_source_span_t first = actual.fields[0];
  if (first.length > 1 && p->source[first.start] == '-') {
    if (first.length != 2 || p->source[first.start + 1] != '-' ||
        actual.count == 1)
      return SHELL_DEP_EUNMODELED;
    ++actual.fields;
    ++rows;
    --actual.count;
  }
  shell_act_bytes_t bytes;
  st = shell_act_format(p->source, p->bank_size, actual, &bytes);
  if (st)
    return st;
  if (p->on_print)
    p->on_print(m->context,
                &(act_print_t){p->source, op->site, &fds->slot[1], &bytes,
                               actual, m->report.requests, rows});
  *raw = bytes.status;
  ++m->report.prints;
  m->report.printed_bytes += bytes.length;
  return SHELL_DEP_OK;
}
static bool job_ref(const char *, shell_source_span_t, bool,
                    shell_source_span_t *) SHELL_NONNULL(1, 4);
static SHELL_NONNULL(1, 2, 5, 6) shell_dep_error_t
    primary_truth(const act_machine_t *m, const shell_conditional_primary_t *q,
                  act_completion_t prior, shell_act_args_t args,
                  unsigned *compared, bool *truth, bool fresh) {
  const act_program_t *p = m->program;
  const char *s = p->source;
  if (p->uses_jobs && (q->predicate == SHELL_CONDITIONAL_STRING_EQUAL ||
                       q->predicate == SHELL_CONDITIONAL_STRING_NOT_EQUAL)) {
    unsigned token[2] = {0};
    for (unsigned j = 0; j < 2; ++j) {
      shell_source_span_t field = {(unsigned)q->operands[j],
                                   (unsigned)q->operand_lengths[j]},
                          name;
      if (!job_ref(s, field, true, &name) || !name.length)
        continue;
      const act_binding_t *b = act_lookup(&m->jobs, s, name);
      if (b && b->kind == ACT_BIND_JOB)
        token[j] = b->token;
    }
    if (token[0] || token[1]) {
      if (!token[0] || !token[1])
        return SHELL_DEP_EUNMODELED;
      *truth = (token[0] == token[1]) !=
               (q->predicate == SHELL_CONDITIONAL_STRING_NOT_EQUAL);
      return SHELL_DEP_OK;
    }
  }
  if (q->predicate == SHELL_CONDITIONAL_POSITIONAL_SET) {
    unsigned pos = 0, k, n = (unsigned)q->operand_lengths[0];
    if ((!m->stack.depth && !p->positionals) ||
        !slice_decimal(s + q->operands[0], n, &pos, &k) || pos != n || !k)
      return SHELL_DEP_EUNMODELED;
    *truth = k <= args.count;
    return SHELL_DEP_OK;
  }
  if (q->predicate == SHELL_CONDITIONAL_VARIABLE_SET) {
    shell_source_span_t name = {(unsigned)q->operands[0],
                                (unsigned)q->operand_lengths[0]};
    if (!identifier(s, name) ||
        !shell_builtin_plain_scalar_name(s + name.start, name.length))
      return SHELL_DEP_EUNMODELED;
    const act_binding_t *b = act_lookup(&m->jobs, s, name);
    if (known_unset(m, name))
      *truth = false;
    else if (b && !b->latent &&
             (b->kind == ACT_BIND_BYTES || b->kind == ACT_BIND_RESULT ||
              b->kind == ACT_BIND_JOB))
      *truth = true;
    else
      return SHELL_DEP_EUNMODELED;
    return SHELL_DEP_OK;
  }
  if (shell_conditional_numeric(q->predicate) &&
      !shell_conditional_word_dynamic(s + q->operands[0],
                                      q->operand_lengths[0]) &&
      !shell_conditional_word_dynamic(s + q->operands[1],
                                      q->operand_lengths[1]) &&
      shell_conditional_evaluate_intrinsic_numeric(s, q, truth))
    return SHELL_DEP_OK;
  act_subject_t numbers[2];
  unsigned sources[2] = {0};
  shell_conditional_value_t values[2] = {{0}};
  for (unsigned j = 0; j < q->operand_count; ++j) {
    shell_source_span_t x = {(unsigned)q->operands[j],
                             (unsigned)q->operand_lengths[j]},
                        name;
    act_word_t arithmetic;
    if (p->numbers && number_word(s, x, true, &arithmetic)) {
      shell_source_span_t value;
      shell_dep_error_t st =
          act_number_field(&m->jobs, args, arithmetic.bytes, &value);
      if (st)
        return st;
      values[j] =
          (shell_conditional_value_t){s + value.start, value.length, true};
      continue;
    }
    act_op_t stage = {0};
    if (p->foreground_pipes && p->results && pipeline_word(s, x, &stage)) {
      act_member_t v;
      shell_dep_error_t st =
          act_member(&m->report.last_pipeline, fresh, stage.stage_index,
                     stage.stage_reverse, stage.stage_count, &v);
      if (st)
        return st;
      sources[j] = v.source;
      act_status_subject(v.byte, numbers + j);
      values[j] = (shell_conditional_value_t){numbers[j].bytes,
                                              numbers[j].length, true};
      continue;
    }
    if (p->results && (spelling(s, x, "$?") || spelling(s, x, "\"$?\""))) {
      act_status_subject(prior.byte, numbers + j);
      values[j] = (shell_conditional_value_t){numbers[j].bytes,
                                              numbers[j].length, true};
      sources[j] = prior.forwarded;
      continue;
    }
    if (m->stack.depth || p->positionals) {
      shell_source_span_t z = x;
      if (z.length >= 2 && s[z.start] == '"' &&
          s[z.start + z.length - 1] == '"') {
        ++z.start;
        z.length -= 2;
      }
      if (spelling(s, z, "$#") || spelling(s, z, "${#}")) {
        act_status_subject((unsigned char)args.count, numbers + j);
        values[j] = (shell_conditional_value_t){numbers[j].bytes,
                                                numbers[j].length, true};
        continue;
      }
      if (z.length > 1 && s[z.start] == '$') {
        ++z.start;
        --z.length;
        if (z.length > 2 && s[z.start] == '{' &&
            s[z.start + z.length - 1] == '}') {
          ++z.start;
          z.length -= 2;
        } else if (z.length != 1)
          z.length = 0;
        unsigned cursor = 0, k;
        if (slice_decimal(s + z.start, z.length, &cursor, &k) &&
            cursor == z.length && k) {
          shell_source_span_t val =
              k <= args.count ? args.fields[k - 1] : (shell_source_span_t){0};
          values[j] =
              (shell_conditional_value_t){s + val.start, val.length, true};
          continue;
        }
      }
    }
    shell_source_span_t z = x;
    if (z.length >= 2 && s[z.start] == '"' &&
        s[z.start + z.length - 1] == '"') {
      ++z.start;
      z.length -= 2;
    }
    if (z.length >= 5 && !memcmp(s + z.start, "${#", 3) &&
        s[z.start + z.length - 1] == '}') {
      shell_source_span_t key = {z.start + 3, z.length - 4};
      if (identifier(s, key) &&
          shell_builtin_plain_scalar_name(s + key.start, key.length)) {
        const act_binding_t *b = act_lookup(&m->jobs, s, key);
        unsigned length = 0;
        if (!known_unset(m, key)) {
          if (!b || b->kind != ACT_BIND_BYTES)
            return SHELL_DEP_EUNMODELED;
          length = b->value.length;
          if (m->mode != SHELL_DEP_ENTRY_CHARACTERS_C_POSIX) {
            shell_scalar_character_bounds_t bounds;
            if (!shell_scalar_character_bounds(s + b->value.start, length,
                                               &bounds) ||
                !bounds.utf8_valid ||
                (m->mode == SHELL_DEP_ENTRY_CHARACTERS_EITHER &&
                 bounds.lower != length))
              return SHELL_DEP_EUNMODELED;
            length = (unsigned)bounds.lower;
          }
        }
        if (length > 255)
          return SHELL_DEP_ETRUNC;
        act_status_subject((unsigned char)length, numbers + j);
        values[j] = (shell_conditional_value_t){numbers[j].bytes,
                                                numbers[j].length, true};
        continue;
      }
    }
    act_word_t reg;
    if (act_match_word(s, x, false, &reg)) {
      if (!p->uses_matches)
        return SHELL_DEP_EUNMODELED;
      shell_source_span_t hit = act_match_value(&m->jobs, &reg);
      values[j] = (shell_conditional_value_t){s + hit.start, hit.length, true};
      continue;
    }
    act_word_t chosen;
    if (p->choices && act_choice_decode(s, x, &chosen)) {
      act_values_t v;
      shell_dep_error_t st =
          act_expand_bound(&m->jobs, s, &chosen, 1, args, NULL, &v);
      if (st)
        return st;
      if (v.count != 1)
        return SHELL_DEP_EUNMODELED;
      values[j] = (shell_conditional_value_t){s + v.fields[0].start,
                                              v.fields[0].length, true};
      continue;
    }
    act_word_t cell;
    if (p->indexed_arrays && act_array_subject(s, x, &cell)) {
      if (cell.role == ACT_SIZE) {
        const act_array_t *a = act_array_get(&m->jobs, s, cell.bytes);
        if (!a)
          return SHELL_DEP_EUNMODELED;
        act_status_subject((unsigned char)a->count, numbers + j);
        values[j] = (shell_conditional_value_t){numbers[j].bytes,
                                                numbers[j].length, true};
      } else if (cell.role == ACT_ELEMENT) {
        act_values_t v;
        shell_dep_error_t st =
            act_expand_bound(&m->jobs, s, &cell, 1, args, NULL, &v);
        if (st)
          return st;
        if (v.count != 1)
          return SHELL_DEP_EUNMODELED;
        values[j] = (shell_conditional_value_t){s + v.fields[0].start,
                                                v.fields[0].length, true};
      } else
        return SHELL_DEP_EUNMODELED;
      continue;
    }
    if (job_ref(s, x, true, &name) && name.length) {
      const act_binding_t *b = act_lookup(&m->jobs, s, name);
      if (b && b->kind == ACT_BIND_RESULT) {
        act_status_subject(b->result.byte, numbers + j);
        values[j] = (shell_conditional_value_t){numbers[j].bytes,
                                                numbers[j].length, true};
        sources[j] = b->result.source;
        continue;
      }
      if (b && b->kind == ACT_BIND_JOB &&
          (q->predicate == SHELL_CONDITIONAL_STRING_EMPTY ||
           q->predicate == SHELL_CONDITIONAL_STRING_NONEMPTY)) {
        *truth = q->predicate == SHELL_CONDITIONAL_STRING_NONEMPTY;
        return SHELL_DEP_OK;
      }
      if (known_unset(m, name)) {
        values[j] = (shell_conditional_value_t){s, 0, true};
        continue;
      }
      if (!b || b->kind != ACT_BIND_BYTES)
        return SHELL_DEP_EUNMODELED;
      values[j] = (shell_conditional_value_t){s + b->value.start,
                                              b->value.length, true};
    } else if (shell_conditional_word_dynamic(s + x.start, x.length))
      return SHELL_DEP_EUNMODELED;
  }
  if (q->operand_count == 2 && !!sources[0] != !!sources[1])
    *compared = sources[0] ? sources[0] : sources[1];
  if (shell_conditional_numeric(q->predicate)) {
    for (unsigned k = 0; k < 2; k++) {
      const char *v = values[k].known ? values[k].data : s + q->operands[k];
      unsigned width = (unsigned)(values[k].known ? values[k].length
                                                  : q->operand_lengths[k]);
      unsigned cursor = 0, x;
      if (!slice_decimal(v, width, &cursor, &x) || cursor != width)
        return SHELL_DEP_EUNMODELED;
    }
  }
  return shell_conditional_evaluate(s, q, values, truth,
                                    SHELL_BASH_OPTION_CLEAN_DEPENDENCY)
             ? SHELL_DEP_OK
             : SHELL_DEP_EUNMODELED;
}
/* The shared parser emits bounded postorder trees. A compound predicate
is not itself a comparison of one producer. Retain the incoming byte
across all reached primaries, including grouped tests. */
static SHELL_NONNULL(1, 5, 6) shell_dep_error_t
    condition_truth(act_machine_t *m, unsigned index, act_completion_t prior,
                    shell_act_args_t args, unsigned *compared, bool *truth,
                    bool fresh) {
  const shell_condition_node_t *node = m->program->predicates + index;
  if (node->operation == SHELL_CONDITION_PRIMARY &&
      node->primary.predicate == SHELL_CONDITIONAL_DECIMAL_CAPTURE) {
    if (m->stage)
      return SHELL_DEP_EUNMODELED;
    const shell_conditional_primary_t *q = &node->primary;
    const char *s = m->program->source;
    shell_source_span_t x = {(unsigned)q->operands[0],
                             (unsigned)q->operand_lengths[0]},
                        name, value;
    shell_act_row_ref_t row = {0};
    shell_act_match_ref_t parent = {0};
    bool resolved = false;
    act_word_t subject;
    if ((m->program->indexed_arrays && act_array_subject(s, x, &subject)) ||
        (m->program->choices && act_choice_decode(s, x, &subject))) {
      if (subject.role == ACT_ELEMENT) {
        const act_cell_t *origin;
        shell_dep_error_t st =
            act_project_cell(&m->jobs, s, subject, args, &value, &origin);
        if (st)
          return st;
        if (origin) {
          parent = origin->match;
          row = origin->row;
        }
        resolved = true;
      } else {
        if (subject.role != ACT_CHOICE)
          return SHELL_DEP_EUNMODELED;
        act_values_t one;
        shell_dep_error_t st =
            act_expand_bound(&m->jobs, s, &subject, 1, args, NULL, &one);
        if (st)
          return st;
        if (one.count != 1)
          return SHELL_DEP_EUNMODELED;
        value = one.fields[0];
        resolved = true;
      }
    }
    act_word_t reg;
    if (act_match_word(s, x, false, &reg)) {
      parent = act_match_ref(&m->jobs, &reg, 0);
      value = act_match_value(&m->jobs, &reg);
      resolved = true;
    }
    if (m->stack.depth || m->program->positionals) {
      shell_source_span_t z = x;
      if (z.length >= 2 && s[z.start] == '"' &&
          s[z.start + z.length - 1] == '"') {
        ++z.start;
        z.length -= 2;
      }
      if (z.length >= 2 && s[z.start] == '$') {
        ++z.start;
        --z.length;
        if (z.length >= 3 && s[z.start] == '{' &&
            s[z.start + z.length - 1] == '}') {
          ++z.start;
          z.length -= 2;
        } else if (z.length != 1)
          z.length = 0;
        unsigned k, at = 0;
        if (z.length && s[z.start] != '0' &&
            slice_decimal(s + z.start, z.length, &at, &k) && at == z.length &&
            k) {
          if (k <= args.count && m->stack.depth) {
            const act_frame_t *frame = m->stack.frames + m->stack.depth - 1u;
            /* A temporary sourced vector is not the enclosing function frame.
             */
            if (args.fields == frame->values.fields + frame->offset) {
              unsigned slot = frame->offset + k - 1u;
              parent = frame->trace.matches[slot];
              row = frame->trace.rows[slot];
            }
          }
          value = k <= args.count ? args.fields[k - 1]
                                  : (shell_source_span_t){x.start, 0};
          resolved = true;
        }
      }
    }
    if (job_ref(s, x, true, &name) && name.length) {
      const act_binding_t *b = act_lookup(&m->jobs, s, name);
      if (!b || b->latent ||
          (b->kind != ACT_BIND_BYTES && b->kind != ACT_BIND_UNSET))
        return SHELL_DEP_EUNMODELED;
      parent = b->match;
      row = b->row;
      value = b->kind == ACT_BIND_BYTES ? b->value
                                        : (shell_source_span_t){x.start, 0};
      resolved = true;
    }
    shell_dep_error_t matched = act_match_decimal(
        &m->jobs, &m->report, m->program->source, &node->primary,
        m->mode == SHELL_DEP_ENTRY_CHARACTERS_C_POSIX, truth,
        resolved ? &value : NULL);
    if (matched || !m->program->on_match)
      return matched;
    if (!resolved) {
      unsigned quote = (unsigned)shell_conditional_decimal_subject_quote_width(
          s + x.start, x.length);
      value = (shell_source_span_t){x.start + quote, x.length - 2u * quote};
    }
    const act_match_state_t *hit = &m->jobs.rematch;
    act_match_event_t event = {.parent = parent,
                               .row = row,
                               .pattern = hit->pattern,
                               .subject = value,
                               .whole = hit->group[0],
                               .group = hit->group[1],
                               .identity = hit->identity,
                               .activation = m->activations[m->stack.depth],
                               .iteration = m->iteration ? m->iteration->id : 0,
                               .child = m->child ? m->child->identity : 0,
                               .worker = m->worker,
                               .ordinal = m->report.requests};
    return m->program->on_match(m->context, s, &event);
  }
  if (node->operation == SHELL_CONDITION_PRIMARY)
    return primary_truth(m, &node->primary, prior, args, compared, truth,
                         fresh);
  unsigned discarded = 0;
  shell_dep_error_t st =
      condition_truth(m, node->left, prior, args, &discarded, truth, fresh);
  if (st)
    return st;
  if (node->operation == SHELL_CONDITION_NOT) {
    *truth = !*truth;
    return SHELL_DEP_OK;
  }
  if (*truth != (node->operation == SHELL_CONDITION_AND))
    return SHELL_DEP_OK;
  return condition_truth(m, node->right, prior, args, &discarded, truth, fresh);
}
static SHELL_NONNULL(1, 3) shell_dep_error_t
    next_completion(act_machine_t *m, uint32_t eligible,
                    act_completion_t *out) {
  act_jobs_t *jobs = &m->jobs;
  if (!eligible) {
    *out = (act_completion_t){.byte = 127};
    return SHELL_DEP_OK;
  }
  if (eligible & ~jobs->completed)
    return SHELL_DEP_EUNMODELED;
  if (eligible & (eligible - 1)) {
    if (!m->program->choose_job)
      return SHELL_DEP_EUNMODELED;
    unsigned rank = m->program->choose_job(m->context, active_count(eligible));
    while (rank--)
      eligible &= eligible - 1;
    eligible &= 0u - eligible;
  }
  unsigned slot = 0;
  while (!(eligible & (UINT32_C(1) << slot)))
    ++slot;
  jobs->live &= ~eligible;
  *out = (act_completion_t){.joined = slot + 1, .byte = jobs->status[slot]};
  return SHELL_DEP_OK;
}
/* A lexical redirection saves its destinations and move sources only.
 * A new alias created in the body can outlive the original destination. */
static void undo_setup(const act_program_t *p, const act_op_t *op,
                       const shell_act_fds_t *prior, shell_act_fds_t *current) {
  for (unsigned j = 0; j < op->actions; j++) {
    const act_redir_t *a = p->redirect + op->first_action + j;
    current->slot[a->dst] = prior->slot[a->dst];
    if (a->both)
      current->slot[2] = prior->slot[2];
    if (a->kind == ACT_MOVE)
      current->slot[a->src] = prior->slot[a->src];
  }
}
static SHELL_NONNULL(1, 2, 3) shell_dep_error_t
    directory_line(act_machine_t *m, const act_op_t *op,
                   const shell_act_fds_t *fds) {
  const act_program_t *p = m->program;
  shell_source_span_t path = m->jobs.cwd;
  if (!path.length || !p->io || !p->io->print_stream ||
      !fds->slot[1].writable || m->stage || m->worker)
    return SHELL_DEP_EUNMODELED;
  if (path.length >= SHELL_ACT_BYTES)
    return SHELL_DEP_ETRUNC;
  shell_act_bytes_t bytes = {.length = path.length + 1u};
  memcpy(bytes.bytes, p->source + path.start, path.length);
  bytes.bytes[path.length] = '\n';
  if (p->on_print)
    p->on_print(m->context, &(act_print_t){p->source,
                                           op->site,
                                           &fds->slot[1],
                                           &bytes,
                                           {0},
                                           m->report.requests,
                                           NULL});
  ++m->report.prints;
  m->report.printed_bytes += bytes.length;
  return SHELL_DEP_OK;
}
/* One four-digit octal word or three symbolic clauses. Even the
 * longest reusable line is bounded independently of source length. */
static SHELL_NONNULL(4) void mask_line(unsigned mask, bool symbolic,
                                       bool reusable, shell_act_bytes_t *out) {
  char *q = out->bytes;
  if (reusable) {
    memcpy(q, "umask ", 6);
    q += 6;
    if (symbolic) {
      memcpy(q, "-S ", 3);
      q += 3;
    }
  }
  if (!symbolic) {
    *q++ = '0';
    for (unsigned i = 3; i; i--)
      *q++ = (char)('0' + ((mask >> (3u * (i - 1u))) & 7u));
  } else
    for (unsigned j = 0; j < 3; j++) {
      if (j)
        *q++ = ',';
      *q++ = "ugo"[j];
      *q++ = '=';
      for (unsigned bit = 0; bit < 3; bit++)
        if (!(mask & (0400u >> (3u * j + bit))))
          *q++ = "rwx"[bit];
    }
  *q++ = '\n';
  out->length = (unsigned)(q - out->bytes);
}
static SHELL_NONNULL(1, 2, 3) shell_dep_error_t
    mask_output(act_machine_t *m, const act_op_t *op,
                const shell_act_fds_t *fds, unsigned mask, bool symbolic,
                bool reusable) {
  const act_program_t *p = m->program;
  if (!p->io || !p->io->print_stream || !fds->slot[1].writable || m->stage ||
      m->worker)
    return SHELL_DEP_EUNMODELED;
  shell_act_bytes_t bytes = {0};
  mask_line(mask, symbolic, reusable, &bytes);
  if (p->on_print)
    p->on_print(m->context, &(act_print_t){p->source,
                                           op->site,
                                           &fds->slot[1],
                                           &bytes,
                                           {0},
                                           m->report.requests,
                                           NULL});
  ++m->report.prints;
  m->report.printed_bytes += bytes.length;
  return SHELL_DEP_OK;
}
static int exit_compare(const char *a, size_t n, const char *b, size_t m) {
  int cmp = memcmp(a, b, n < m ? n : m);
  return cmp ? cmp : n < m ? -1 : n > m ? 1 : 0;
}
static shell_dep_error_t exit_intern(const act_program_t *p, const char *data,
                                     size_t length, shell_source_span_t *out) {
  unsigned lo = 0, hi = p->exit_pool_count;
  while (lo < hi) {
    unsigned mid = lo + (hi - lo) / 2;
    shell_source_span_t x = p->exit_pool[mid];
    int cmp = exit_compare(data, length, p->source + x.start, x.length);
    if (!cmp) {
      *out = x;
      return SHELL_DEP_OK;
    }
    if (cmp < 0)
      hi = mid;
    else
      lo = mid + 1;
  }
  return SHELL_DEP_EUNMODELED;
}
static shell_dep_error_t exit_number(const act_program_t *p, unsigned char byte,
                                     shell_source_span_t *out) {
  act_subject_t scalar;
  act_status_subject(byte, &scalar);
  return exit_intern(p, scalar.bytes, scalar.length, out);
}
/* Freeze only the selected evidence, not the caller's full frame. */
static shell_dep_error_t exit_positional(const act_frame_t *frame, unsigned pos,
                                         act_registration_t *slot) {
  slot->position = pos;
  if (!frame || pos > frame->values.count - frame->offset) {
    slot->registered = (shell_source_span_t){0};
    return SHELL_DEP_OK;
  }
  unsigned j = frame->offset + pos - 1;
  slot->known = true;
  slot->registered = frame->values.fields[j];
  slot->match = frame->trace.matches[j];
  slot->supplier = frame->trace.suppliers[j];
  slot->row = frame->trace.rows[j];
  if (frame->trace.count) {
    act_globs_t projected = {0};
    shell_act_args_t args = {frame->values.fields + frame->offset,
                             frame->values.count - frame->offset};
    shell_dep_error_t st =
        act_forward(&frame->trace, frame->offset,
                    (act_word_t){.role = ACT_INDEX, .index = (int)pos}, args, 1,
                    1, &projected);
    if (st)
      return st;
    if (projected.used)
      slot->origin = projected.events[0];
  }
  return SHELL_DEP_OK;
}
/* A comma sequence publishes only its last expression. No expansion
 * within a sequence: Bash would expand the entire word before writes. */
static shell_dep_error_t number_sequence(act_machine_t *m,
                                         shell_source_span_t span,
                                         shell_arithmetic_for_phase_t phase,
                                         act_number_frame_t frame,
                                         shell_arithmetic_for_result_t *out) {
  const char *s = m->program->source;
  unsigned at = span.start, end = at + span.length;
  bool many = memchr(s + at, ',', span.length) != NULL;
  if (many &&
      (memchr(s + at, '$', span.length) || memchr(s + at, '?', span.length)))
    return SHELL_DEP_EUNMODELED;
  for (;;) {
    unsigned next = at;
    while (next < end && s[next] != ',')
      ++next;
    shell_dep_error_t st = act_number_eval(m->program, &m->jobs,
                                           (shell_source_span_t){at, next - at},
                                           phase, frame, out);
    if (st)
      return st;
    if (many && out->empty)
      return SHELL_DEP_EUNMODELED;
    if (out->store)
      ++m->report.number_writes;
    if (out->store)
      binding_event(m,
                    (shell_source_span_t){(unsigned)(out->update.name - s),
                                          (unsigned)out->update.name_length});
    if (next == end)
      return SHELL_DEP_OK;
    if (m->report.steps == ACT_STEPS)
      return SHELL_DEP_ETRUNC;
    ++m->report.steps;
    at = next + 1;
  }
}
static shell_dep_error_t walk(act_machine_t *m, unsigned first, unsigned end,
                              bool tested, const shell_source_span_t *iterator,
                              act_completion_t *out) {
  const act_program_t *p = m->program;
  unsigned previous_end = 0;
  act_completion_t current = *out;
  for (unsigned i = first; i < end; ++i) {
    act_frame_t *frame = m->stack.depth ? &m->stack.frames[m->stack.depth - 1u]
                         : p->positionals ? &m->root
                                          : NULL;
    shell_act_args_t args =
        frame ? (shell_act_args_t){frame->values.fields + frame->offset,
                                   frame->values.count - frame->offset}
              : (shell_act_args_t){0};
    if (m->reading && m->read_depth == m->stack.depth &&
        (m->temporary || !m->inherited_frame))
      args = m->read_args;
    if (m->report.steps == ACT_STEPS)
      return SHELL_DEP_ETRUNC;
    ++m->report.steps;
    const act_op_t *op = p->ops + i;
    unsigned body = i + 1u;
    if (op->end)
      i = op->end -
          1u; /* Skip children even when the owner is short-circuited. */
    act_link_t next = i + 1u < end ? p->ops[i + 1u].incoming : ACT_ALWAYS;
    act_context_t context =
        act_context(op->incoming, next, tested, current.byte);
    if (!context.run)
      continue;

    if (op->background && !m->worker) {
      /* Only single top-level submissions. Parent assignment and wait
       * ownership never migrate into the forked application. */
      if (m->stack.depth || op->end || op->incoming != ACT_ALWAYS ||
          next != ACT_ALWAYS || tested ||
          (op->kind != ACT_CALL && op->kind != ACT_REQUEST))
        return SHELL_DEP_EUNMODELED;
      unsigned token;
      shell_dep_error_t st = act_launch(&m->jobs, op->site, &token);
      if (st != SHELL_DEP_OK)
        return st;
      if (p->on_fork)
        p->on_fork(m->context, token, op->site, m->report.requests);
      act_completion_t child = current;
      unsigned saved_creation = m->jobs.creation;
      act_match_state_t parent_match = m->jobs.rematch;
      option_cursor_t parent_parser = m->jobs.scanner;
      shell_source_span_t saved_cwd = m->jobs.cwd;
      bool saved_execfail = m->execfail;
      unsigned parent_mode = m->mode, parent_options = m->options;
      shell_source_span_t parent_path = m->path;
      bool parent_set = m->path_set;
      unsigned saved = m->jobs.bindings;
      memcpy(m->parent, m->jobs.saved, saved * sizeof *m->parent);
      shell_act_fds_t parent_fds = m->fds;
      if (p->io && !act_input_redirect(p, op))
        m->fds.slot[0] =
            (shell_act_fd_t){.mode = SHELL_ACT_ASYNC_NULL,
                             .origin = SHELL_ACT_FDS + ACT_STEPS + token,
                             .readable = true};
      m->worker = token;
      st = walk(m, i, i + 1u, false, NULL, &child);
      m->worker = 0;
      m->fds = parent_fds;
      memcpy(m->jobs.saved, m->parent, saved * sizeof *m->parent);
      m->jobs.bindings = saved;
      m->jobs.creation = saved_creation;
      m->jobs.rematch = parent_match;
      m->jobs.scanner = parent_parser;
      m->jobs.cwd = saved_cwd;
      m->execfail = saved_execfail;
      m->mode = parent_mode;
      m->options = parent_options;
      m->path = parent_path;
      m->path_set = parent_set;
      if (st != SHELL_DEP_OK)
        return st;
      if (child.reason == ACT_HANDOFF)
        m->report.worker_handoffs |= UINT32_C(1) << (token - 1u);
      st = act_finish(&m->jobs, token, child.byte);
      if (st != SHELL_DEP_OK)
        return st;
      current = (act_completion_t){0};
      continue;
    }
    m->jobs.numeric_status = current.byte;
    m->jobs.numeric_mode = m->mode;
    if (op->negated)
      context.tested = true;
    unsigned forwarded = 0, compared = 0, joined_token = 0;
    bool setup_failed = false;
    unsigned char raw = op->value;
    if (op->kind == ACT_PERSIST || op->kind == ACT_TRANSIENT) {
      shell_act_fds_t changed = m->fds;
      bool ok;
      shell_dep_error_t st = act_setup(p, op, &m->jobs, args, &m->report,
                                       &changed, m->worker, &ok);
      if (st)
        return st;
      if (ok) {
        if (op->kind == ACT_PERSIST) {
          m->fds = changed;
          if (p->on_persist && op->actions) {
            shell_act_request_t snapshot = {.source = p->source,
                                            .site = op->site,
                                            .fds = &m->fds,
                                            .ordinal = m->report.requests,
                                            .call = m->call,
                                            .child = m->child,
                                            .stage = m->stage,
                                            .worker = m->worker};
            st = p->on_persist(m->context, &snapshot);
            if (st)
              return st;
          }
        }
        if (m->stage)
          stage_masks(m, &changed);
      }
      raw = (unsigned char)!ok;
      goto complete_command;
    }
    if (op->kind == ACT_PRINT_STREAM || op->kind == ACT_PWD) {
      shell_act_fds_t local = m->fds;
      if (op->actions) {
        bool ok;
        shell_dep_error_t setup = act_setup(p, op, &m->jobs, args, &m->report,
                                            &local, m->worker, &ok);
        if (setup)
          return setup;
        if (!ok) {
          raw = 1;
          setup_failed = true;
          goto complete_command;
        }
      }
      shell_dep_error_t st =
          op->kind == ACT_PWD
              ? directory_line(m, op, &local)
              : print_stream(m, op, args, &local, iterator, &raw);
      if (st)
        return st;
      goto complete_command;
    }
    if (op->kind == ACT_READ_ARRAY || op->kind == ACT_RECORD ||
        op->kind == ACT_BATCH) {
      const shell_act_inputs_t *inputs = p->io->inputs;
      shell_act_fds_t local = m->fds;
      if (op->actions) {
        bool success;
        shell_dep_error_t setup = act_setup(p, op, &m->jobs, args, &m->report,
                                            &local, m->worker, &success);
        if (setup != SHELL_DEP_OK)
          return setup;
        if (!success) {
          setup_failed = true;
          raw = 1;
          goto complete_command;
        }
      }
      act_batch_spec_t batch = {.head = inputs->mapfile};
      unsigned input_fd = op->input_fd;
      if (op->kind == ACT_BATCH) {
        act_values_t values;
        shell_dep_error_t st =
            act_expand_bound(&m->jobs, p->source, p->words + op->words,
                             op->count, args, iterator, &values);
        if (st)
          return st;
        st = act_batch_parse(p->source, values.fields, values.count, &batch);
        if (st)
          return st;
        input_fd = batch.input_fd;
      }
      const shell_act_fd_t *handle = local.slot + input_fd;
      unsigned key;
      shell_dep_error_t st = shell_act_feed(
          p->source, p->bank_size, inputs->feeds, inputs->count, handle, &key);
      if (st != SHELL_DEP_OK)
        return st;
      shell_record_reader_t reader = op->reader;
      reader.character_mode = (unsigned char)m->mode;
      unsigned *cursor = m->cursor->offset + handle->origin;
      if (op->kind == ACT_BATCH) {
        shell_act_batch_t view;
        st = shell_act_batch(p->source, p->bank_size, inputs->feeds[key].bytes,
                             *cursor, &batch.batch, &view);
        if (st)
          return st;
        unsigned events = view.count ? view.count : 1u;
        if (events > ACT_STEPS - m->report.input_events)
          return SHELL_DEP_ETRUNC;

        batch.prior_events = m->report.input_events;
        st = act_batch_store(&m->jobs, p, &batch, &view);
        if (st)
          return st;
        fill_event(m, op, &batch, key, view.count);
        if (p->on_record) {
          if (view.skipped) {
            shell_act_record_t skip = {.start = *cursor, .next = view.first};
            act_record_event_t event = {.target = batch.head,
                                        .bulk = m->report.input_events + 1u,
                                        .discarded = true,
                                        .record = &skip,
                                        .site = op->site,
                                        .iteration = m->iteration,
                                        .feed = key,
                                        .origin = handle->origin,
                                        .ordinal = m->report.requests,
                                        .fd = input_fd};
            p->on_record(m->context, &event);
          }
          shell_source_span_t bytes = inputs->feeds[key].bytes;
          for (unsigned j = 0; j < events; j++) {
            shell_act_record_t item = {
                .start =
                    view.count ? view.values[j].start - bytes.start : view.next,
                .next = j + 1u < view.count
                            ? view.values[j + 1u].start - bytes.start
                            : view.next,
                .count = view.count ? 1u : 0};
            if (view.count)
              item.fields[0] = view.values[j];
            act_record_event_t event = {
                .target = batch.head,
                .bulk = m->report.input_events + 1u,
                .record = &item,
                .partial =
                    view.count && !(view.terminated & (UINT32_C(1) << j)),
                .site = op->site,
                .iteration = m->iteration,
                .feed = key,
                .origin = handle->origin,
                .identity = m->report.input_events + j + 1u,
                .ordinal = m->report.requests,
                .fd = input_fd};
            p->on_record(m->context, &event);
          }
        }
        m->report.input_events += events;
        m->report.record_bytes += view.next - *cursor;
        *cursor = view.next;
        ++m->report.batches;
        m->report.batch_rows += view.count;
        binding_event(m, batch.head);
        raw = 0;
        goto complete_command;
      }
      if (m->report.input_events == ACT_STEPS)
        return SHELL_DEP_ETRUNC;
      shell_act_record_t row;
      st = (op->kind == ACT_READ_ARRAY ? shell_act_scan_array : shell_act_scan)(
          p->source, p->bank_size, inputs->feeds[key].bytes, *cursor, &reader,
          &row);
      if (st != SHELL_DEP_OK)
        return st;
      if (op->kind == ACT_READ_ARRAY) {
        act_batch_spec_t spec = {.head = op->head,
                                 .prior_events = m->report.input_events,
                                 .columns = true};
        shell_act_batch_t fields = {.count = row.count};
        memcpy(fields.values, row.fields, row.count * sizeof *fields.values);
        st = act_batch_store(&m->jobs, p, &spec, &fields);
        if (st)
          return st;
        fill_event(m, op, &spec, key, row.count);
        binding_event(m, op->head);
      } else
        for (unsigned j = 0; j < row.count; ++j) {
          shell_source_span_t name = p->words[op->words + j].bytes;
          st = act_store(
              &m->jobs, p->source,
              (act_binding_t){.name = name,
                              .value = row.fields[j],
                              .row = {(uint16_t)(m->report.input_events + 1u),
                                      (unsigned char)(j + 1u)}});
          if (st != SHELL_DEP_OK)
            return st;
          binding_event(m, name);
        }
      *cursor = row.next;
      ++m->report.input_events;
      ++m->report.record_reads;
      if (p->on_record) {
        act_record_event_t event = {
            .target = op->kind == ACT_READ_ARRAY ? op->head
                                                 : (shell_source_span_t){0},
            .bulk = op->kind == ACT_READ_ARRAY ? m->report.input_events : 0,
            .split_array = op->kind == ACT_READ_ARRAY,
            .iteration = m->iteration,
            .record = &row,
            .site = op->site,
            .feed = key,
            .origin = handle->origin,
            .identity = m->report.input_events,
            .ordinal = m->report.requests,
            .fd = op->input_fd};
        p->on_record(m->context, &event);
      }
      m->report.record_bytes += row.next - row.start;
      m->report.record_failures += row.status;
      raw = row.status;
      goto complete_command;
    }
    if (op->kind == ACT_GROUP) {
      shell_act_fds_t save;
      if (op->actions) {
        save = m->fds;
        bool ok;
        shell_dep_error_t setup = act_setup(p, op, &m->jobs, args, &m->report,
                                            &m->fds, m->worker, &ok);
        if (setup != SHELL_DEP_OK)
          return setup;
        if (!ok) {
          m->fds = save;
          current = act_complete(op->negated ? 0 : 1, p->errexit,
                                 context.tested, false);
          if (current.reason != ACT_FALLTHROUGH)
            break;
          continue;
        }
      }
      act_completion_t edge = current;
      shell_dep_error_t st =
          walk(m, body, op->end, context.tested, iterator, &edge);
      if (op->actions)
        undo_setup(p, op, &save, &m->fds);
      if (st != SHELL_DEP_OK)
        return st;
      if (edge.reason != ACT_FALLTHROUGH) {
        *out = edge;
        return SHELL_DEP_OK;
      }
      raw = edge.byte;
      joined_token = edge.joined;
      forwarded = edge.forwarded;
      goto complete_command;
    }
    if (op->kind == ACT_CHILD) {
      /* Only the reached path pays for a bounded snapshot. Keep policy
       * observers and route budgets shared, not dynamic shell mutations. */
      if (m->child && m->child->depth >= ACT_CHILDREN)
        return SHELL_DEP_ETRUNC;
      if (m->worker || m->stage || p->uses_jobs || p->uses_exit)
        return SHELL_DEP_EUNMODELED;
      act_machine_t *sub = malloc(sizeof *sub);
      if (!sub)
        return SHELL_DEP_EWORKSPACE;
      *sub = *m;
      /* Inherited views continue borrowing immutable fields. set -- in a
       * temporary source frame writes into the new shell's private arena. */
      act_values_t scratch;
      if (sub->reading && sub->temporary)
        sub->read_storage = &scratch;
      shell_act_child_t scope = {.parent = m->child,
                                 .depth = m->child ? m->child->depth + 1u : 1u,
                                 .identity = ++sub->report.children,
                                 .site = op->site,
                                 .tested = context.tested,
                                 .activation = m->activations[m->stack.depth]};
      sub->child = &scope;
      if (scope.depth > sub->report.peak_children)
        sub->report.peak_children = scope.depth;
      act_completion_t edge = current;
      bool ok = true;
      shell_dep_error_t st = SHELL_DEP_OK;
      if (op->actions)
        st =
            act_setup(p, op, &sub->jobs, args, &sub->report, &sub->fds, 0, &ok);
      if (st == SHELL_DEP_OK) {
        if (ok)
          st = walk(sub, body, op->end, context.tested, iterator, &edge);
        else
          edge = (act_completion_t){.byte = 1};
      }
      m->report = sub->report;
      free(sub);
      if (st != SHELL_DEP_OK)
        return st;
      if (edge.reason != ACT_FALLTHROUGH && edge.reason != ACT_ABORT &&
          edge.reason != ACT_IMAGE_ERROR && edge.reason != ACT_HANDOFF &&
          edge.reason != ACT_TERMINATE && edge.reason != ACT_RETURN)
        return SHELL_DEP_EUNMODELED;
      m->report.child_handoffs += edge.reason == ACT_HANDOFF;
      m->report.child_exits += edge.reason == ACT_TERMINATE;
      m->report.child_aborts += edge.reason == ACT_ABORT;
      m->report.child_returns += edge.reason == ACT_RETURN;
      raw = edge.byte;
      joined_token = edge.joined;
      forwarded = edge.forwarded;
      goto complete_command;
    }
    if (op->kind == ACT_EXEC_OPTION) {
      if (op->value == 2u)
        raw = (unsigned char)!m->execfail;
      else {
        m->execfail = op->value != 0;
        raw = 0;
      }
      goto complete_command;
    }
    if (op->kind == ACT_RESET_PARSER) {
      if (!p->parser || m->stage)
        return SHELL_DEP_EUNMODELED;
      unsigned depth = m->stack.depth;
      if (op->value && !depth)
        return SHELL_DEP_EUNMODELED;
      if (op->value && !m->saved_parser[depth].pos.index)
        m->saved_parser[depth] = m->jobs.scanner;
      for (unsigned j = 1; j < op->count; j++) {
        shell_source_span_t name = p->words[op->words + j].bytes;
        const act_binding_t *b = act_lookup(&m->jobs, p->source, name);
        if (b && b->kind == ACT_BIND_ARRAY)
          return SHELL_DEP_EUNMODELED;
        if (!b || b->scope != depth) {
          shell_dep_error_t st = act_declare(
              &m->jobs, p->source,
              (act_binding_t){.name = name, .kind = ACT_BIND_UNSET}, depth);
          if (st)
            return st;
          binding_event(m, name);
        }
      }
      unsigned index = op->definition;
      if (!index) {
        act_values_t values;
        shell_dep_error_t ex =
            act_expand_bound(&m->jobs, p->source, p->words + op->words, 1, args,
                             iterator, &values);
        if (ex)
          return ex;
        if (values.count != 1)
          return SHELL_DEP_EUNMODELED;
        shell_source_span_t v = values.fields[0];
        unsigned at = 0;
        if (!v.length || p->source[v.start] == '0' ||
            !slice_decimal(p->source + v.start, v.length, &at, &index) ||
            at != v.length || !index || index > SHELL_ACT_ARGS + 1u)
          return SHELL_DEP_EUNMODELED;
      }
      m->jobs.scanner = (option_cursor_t){.pos = {index, 1}};
      current = (act_completion_t){0};
      continue;
    }
    if (op->kind == ACT_OPTIONS) {
      if (!p->parser)
        return SHELL_DEP_EUNMODELED;
      shell_act_args_t data = args;
      act_globs_t actual = {0};
      act_values_t explicit_data = {0};
      if (op->count > 2) {
        shell_dep_error_t ex = act_glob_args(
            p->source, &m->jobs, p->words + op->words + 2, op->count - 2u, args,
            iterator, p->directory, m->options, frame, &actual);
        if (actual.failed)
          return expansion_failure(m, &actual, out);
        explicit_data = actual.values;
        if (ex)
          return ex;
        if (explicit_data.count)
          data = (shell_act_args_t){explicit_data.fields, explicit_data.count};
      }
      if (!explicit_data.count && !frame && !(m->reading && m->temporary))
        return SHELL_DEP_EUNMODELED;
      act_values_t grammar;
      shell_dep_error_t bound =
          act_expand_bound(&m->jobs, p->source, p->words + op->words, 1, args,
                           iterator, &grammar);
      if (bound)
        return bound;
      if (grammar.count != 1)
        return SHELL_DEP_EUNMODELED;
      shell_source_span_t spec = grammar.fields[0];
      act_values_t names;
      bound = act_expand_bound(&m->jobs, p->source, p->words + op->words + 1u,
                               1, args, iterator, &names);
      if (bound)
        return bound;
      if (names.count != 1)
        return SHELL_DEP_EUNMODELED;
      shell_source_span_t name = names.fields[0];
      if (op->actions || op->pipe_both) {
        shell_act_fds_t fds = m->fds;
        bool ok;
        shell_dep_error_t setup =
            act_setup(p, op, &m->jobs, args, &m->report, &fds, m->worker, &ok);
        if (setup)
          return setup;
        if (!ok) {
          setup_failed = true;
          raw = 1;
          goto complete_command;
        }
        if (m->stage)
          stage_masks(m, &fds);
      } else if (m->stage)
        stage_masks(m, &m->fds);
      shell_act_scan_pos_t pos = m->jobs.scanner.pos;
      unsigned owner = m->activations[m->stack.depth];
      if (pos.offset != 1u) {
        if (pos.index > data.count || m->jobs.scanner.owner != owner)
          return SHELL_DEP_EUNMODELED;
        shell_source_span_t active = data.fields[pos.index - 1u];
        if (active.start != m->jobs.scanner.cluster.start ||
            active.length != m->jobs.scanner.cluster.length)
          return SHELL_DEP_EUNMODELED;
      } else if (pos.index > data.count + 1u)
        pos.index = data.count + 1u;
      shell_act_option_t scan;
      shell_dep_error_t st =
          shell_act_option_step(p->source, spec, name, data, pos, &scan);
      if (st)
        return st;
      shell_source_span_t value = scan.option == '?' ? p->parser->question
                                  : scan.option == ':'
                                      ? (shell_source_span_t){spec.start, 1}
                                      : scan.letter;
      act_binding_t arg = {.name = p->parser->optarg,
                           .value = scan.argument,
                           .kind =
                               scan.present ? ACT_BIND_BYTES : ACT_BIND_UNSET};
      if (scan.present) {
        const shell_act_glob_t *events = NULL;
        unsigned used = 0, slot = scan.argument_field - 1u;
        if (explicit_data.count) {
          events = actual.events;
          used = actual.used;
        } else if (frame &&
                   data.fields == frame->values.fields + frame->offset) {
          events = frame->trace.events;
          used = frame->trace.count;
          slot += frame->offset;
        }
        for (unsigned j = 0; j < used; j++) {
          const shell_act_glob_t *event = events + j;
          if (slot < event->first || slot - event->first >= event->count)
            continue;
          if (scan.kind != SHELL_ACT_SEPARATE || arg.origin.pattern.length)
            return SHELL_DEP_EUNMODELED;
          arg.origin = *event;
          arg.origin.first = 0;
          arg.origin.count = 1;
        }
      }
      if (scan.kind == SHELL_ACT_SEPARATE) {
        unsigned index = scan.argument_field - 1u;
        if (explicit_data.count) {
          arg.supplier = actual.suppliers[index];
          arg.match = actual.matches[index];
          arg.row = actual.rows[index];
        } else if (frame &&
                   data.fields == frame->values.fields + frame->offset) {
          arg.supplier = frame->trace.suppliers[frame->offset + index];
          arg.match = frame->trace.matches[frame->offset + index];
          arg.row = frame->trace.rows[frame->offset + index];
        }
      }
      if (m->stage) {
        const act_binding_t *target = act_lookup(&m->jobs, p->source, name),
                            *implicit =
                                act_lookup(&m->jobs, p->source, arg.name);
        if ((target && target->kind == ACT_BIND_ARRAY) ||
            (implicit && implicit->kind == ACT_BIND_ARRAY))
          return SHELL_DEP_EUNMODELED;
      } else {
        uint16_t identity = (uint16_t)(m->report.scans + 1u);
        if (scan.present) {
          arg.parsed = identity;
          arg.argument = true;
        }
        st = act_store(
            &m->jobs, p->source,
            (act_binding_t){.name = name, .value = value, .parsed = identity});
        if (!st)
          st = act_store(&m->jobs, p->source, arg);
        if (st)
          return st;
        binding_event(m, name);
        binding_event(m, arg.name);
        m->jobs.scanner.event = (shell_act_parse_event_t){
            .ordinal = m->report.requests,
            .incoming = m->jobs.scanner.pos,
            .site = op->site,
            .spec = spec,
            .target = name,
            .identity = m->report.scans + 1u,
            .activation = owner,
            .worker = m->worker,
            .child = m->child ? m->child->identity : 0,
            .entry_vector = !explicit_data.count && frame && !frame->replaced &&
                            !frame->offset &&
                            args.fields == frame->values.fields,
            .extent = data.count,
            .explicit_data = explicit_data.count != 0,
            .step = scan};
        if (!scan.raw || scan.marker) {
          shell_source_span_t control = data.fields[pos.index - 1u];
          control.length = scan.marker ? 2u : pos.offset + 1u;
          m->jobs.scanner.event.control = control;
          const shell_act_glob_t *events = actual.events;
          unsigned count = actual.used, slot = pos.index - 1u;
          if (!explicit_data.count && frame &&
              data.fields == frame->values.fields + frame->offset) {
            events = frame->trace.events;
            count = frame->trace.count;
            slot += frame->offset;
          }
          for (unsigned j = 0; j < count; j++) {
            if (slot < events[j].first ||
                slot - events[j].first >= events[j].count)
              continue;
            if (m->jobs.scanner.event.control_pattern.length)
              return SHELL_DEP_EUNMODELED;
            m->jobs.scanner.event.control_pattern = events[j].pattern;
          }
        }
        if (p->on_scan) {
          st = p->on_scan(m->context, p->source, &m->jobs.scanner.event,
                          m->call);
          if (st)
            return st;
        }
        m->jobs.scanner.pos = scan.after;
        m->jobs.scanner.owner = owner;
        if (scan.after.offset != 1u)
          m->jobs.scanner.cluster = data.fields[scan.after.index - 1u];
      }
      m->report.unknown_options += scan.kind == SHELL_ACT_UNKNOWN_OPTION;
      m->report.missing_values += scan.kind == SHELL_ACT_MISSING_VALUE;
      m->report.stopped_on_data += scan.remaining;
      m->report.end_markers += scan.marker;
      ++m->report.scans;
      m->report.scan_ends += scan.raw;
      raw = scan.raw;
      goto complete_command;
    }
    if (op->kind == ACT_MASK || op->kind == ACT_MASK_CAPTURE) {
      shell_act_fds_t local = m->fds;
      if (op->actions || op->pipe_both) {
        bool ok;
        shell_dep_error_t setup = act_setup(p, op, &m->jobs, args, &m->report,
                                            &local, m->worker, &ok);
        if (setup)
          return setup;
        if (!ok) {
          raw = 1;
          goto complete_command;
        }
        if (m->stage)
          stage_masks(m, &local);
      } else if (m->stage)
        stage_masks(m, &m->fds);
      if (!m->jobs.creation)
        return SHELL_DEP_EUNMODELED;
      act_values_t values;
      shell_dep_error_t expanded =
          act_expand_bound(&m->jobs, p->source, p->words + op->words, op->count,
                           args, iterator, &values);
      if (expanded)
        return expanded;
      unsigned first = 0;
      bool symbolic = false, reusable = false, ended = false;
      while (first < values.count) {
        shell_source_span_t word = values.fields[first];
        if (word.length < 2 || p->source[word.start] != '-')
          break;
        ++first;
        if (spelling(p->source, word, "--")) {
          ended = true;
          break;
        }
        for (unsigned j = 1; j < word.length; j++) {
          char flag = p->source[word.start + j];
          if (flag == 'S')
            symbolic = true;
          else if (flag == 'p')
            reusable = true;
          else
            return SHELL_DEP_EUNMODELED;
        }
      }
      if (op->kind == ACT_MASK_CAPTURE) {
        if (first != values.count)
          return SHELL_DEP_EUNMODELED;
        shell_act_bytes_t bytes = {0};
        mask_line(m->jobs.creation - 1u, symbolic, reusable, &bytes);
        shell_source_span_t value = {0};
        for (unsigned j = 0; j < p->spelling_count; j++) {
          shell_source_span_t word = p->mask_spellings[j];
          if (word.length == bytes.length - 1u &&
              !memcmp(p->source + word.start, bytes.bytes, word.length)) {
            if (value.length)
              return SHELL_DEP_EUNMODELED;
            value = word;
          }
        }
        if (!value.length)
          return SHELL_DEP_EUNMODELED;
        act_binding_t set = {.name = op->capture, .value = value};
        shell_dep_error_t st =
            op->declare_capture
                ? act_declare(&m->jobs, p->source, set, m->stack.depth)
                : act_store(&m->jobs, p->source, set);
        if (!st && op->exporting)
          st = act_export(&m->jobs, p->source, op->capture, true);
        if (st)
          return st;
        ++m->report.captures;
        m->report.captured_bytes += bytes.length;
        ++m->report.trimmed;
        write_event(m, op, op->capture, (shell_source_span_t){0}, 1, 0);
        binding_event(m, op->capture);
        current = (act_completion_t){0};
        continue;
      }
      if (first == values.count) {
        shell_dep_error_t output = mask_output(
            m, op, &local, m->jobs.creation - 1u, symbolic, reusable);
        if (output)
          return output;
        raw = 0;
        goto complete_command;
      }

      shell_source_span_t value = values.fields[first];
      if (!value.length || (!ended && p->source[value.start] == '-'))
        return SHELL_DEP_EUNMODELED;
      unsigned after;
      shell_dep_error_t st =
          shell_act_umask(p->source + value.start, value.length,
                          m->jobs.creation - 1u, &after, &raw);
      if (st)
        return st;
      if (raw)
        ++m->report.mask_failures;
      else {
        ++m->report.mask_changes;
        if (p->on_mask) {
          shell_dep_error_t checked =
              p->on_mask(m->context, after, op->site, m->report.requests);
          if (checked)
            return checked;
        }
        if (symbolic) {
          shell_dep_error_t output =
              mask_output(m, op, &local, after, true, false);
          if (output)
            return output;
        }
        if (!m->stage)
          m->jobs.creation = after + 1u;
      }
      goto complete_command;
    }
    if (op->kind == ACT_CD) {
      if (!p->location || !p->location->change)
        return SHELL_DEP_EUNMODELED;
      const shell_act_navigation_t *nav = p->location;
      shell_act_fds_t local = m->fds;
      if (op->actions || op->pipe_both) {
        bool ok;
        shell_dep_error_t setup = act_setup(p, op, &m->jobs, args, &m->report,
                                            &local, m->worker, &ok);
        if (setup)
          return setup;
        if (!ok) {
          raw = 1;
          goto complete_command;
        }
        if (m->stage)
          stage_masks(m, &local);
      } else if (m->stage)
        stage_masks(m, &m->fds);
      act_values_t paths;
      shell_dep_error_t expanded =
          act_expand_bound(&m->jobs, p->source, p->words + op->words, op->count,
                           args, iterator, &paths);
      if (expanded)
        return expanded;
      unsigned first =
          paths.count && spelling(p->source, paths.fields[0], "--") ? 1u : 0u;
      if (paths.count != first + 1u)
        return SHELL_DEP_EUNMODELED;
      shell_source_span_t target = paths.fields[first], next_dir = {0};
      bool back = spelling(p->source, target, "-");
      if (back) {
        const act_binding_t *old = NULL;
        for (unsigned j = m->jobs.bindings; j; j--)
          if (spelling(p->source, m->jobs.saved[j - 1].name, "OLDPWD")) {
            old = &m->jobs.saved[j - 1];
            break;
          }
        if (!old || old->scope || old->kind != ACT_BIND_BYTES ||
            !act_directory_name(p->source, p->bank_size, old->value))
          return SHELL_DEP_EUNMODELED;
        target = old->value;
      }
      bool absolute = target.length && p->source[target.start] == '/';
      if (!target.length || (!first && p->source[target.start] == '-') ||
          (absolute && !act_directory_name(p->source, p->bank_size, target)))
        return SHELL_DEP_EUNMODELED;
      unsigned domain =
          nav->change(p->source, m->jobs.cwd, target, &next_dir, nav->context);
      if (domain == (SHELL_ACT_CD_OK | SHELL_ACT_CD_FAIL)) {
        if (!p->choose_directory)
          return SHELL_DEP_EUNMODELED;
        domain = p->choose_directory(m->context, 2) ? SHELL_ACT_CD_FAIL
                                                    : SHELL_ACT_CD_OK;
      }
      if (domain == SHELL_ACT_CD_OK) {
        if (!act_directory_name(p->source, p->bank_size, next_dir) ||
            (absolute && !same(p->source, target, next_dir)))
          return SHELL_DEP_EUNMODELED;
        if (!m->stage) {
          for (unsigned j = 0; j < m->jobs.bindings; j++) {
            act_binding_t *b = m->jobs.saved + j;
            bool pwd = spelling(p->source, b->name, "PWD"),
                 old = spelling(p->source, b->name, "OLDPWD");
            if (spelling(p->source, b->name, "CDPATH"))
              return SHELL_DEP_EUNMODELED;
            if (!pwd && !old)
              continue;
            if (b->scope || b->kind != ACT_BIND_BYTES ||
                (pwd && !same(p->source, b->value, m->jobs.cwd)))
              return SHELL_DEP_EUNMODELED;
            *b = (act_binding_t){.name = b->name,
                                 .exported = b->exported,
                                 .value = pwd ? next_dir : m->jobs.cwd};
            binding_event(m, b->name);
          }
          m->jobs.cwd = next_dir;
        }
        if (back) {
          shell_dep_error_t line = directory_line(m, op, &local);
          if (line)
            return line;
        }
        if (p->on_directory) {
          shell_act_request_t visit = {
              .site = op->site,
              .source = p->source,
              .cwd = next_dir,
              .ordinal = m->report.requests,
              .child = m->child,
              .stage = m->stage,
              .worker = m->worker,
              .call = m->call,
              .launch = m->worker ? m->jobs.sites[m->worker - 1u]
                                  : (shell_source_span_t){0}};
          shell_dep_error_t checked = p->on_directory(m->context, &visit);
          if (checked)
            return checked;
        }
        ++m->report.directory_changes;
        raw = 0;
      } else if (domain == SHELL_ACT_CD_FAIL) {
        ++m->report.directory_failures;
        raw = 1;
      } else
        return SHELL_DEP_EUNMODELED;
      goto complete_command;
    }
    if (op->kind == ACT_PIPE_QUERY) {
      raw = (unsigned char)!m->pipefail;
      goto complete_command;
    }
    if (op->kind == ACT_PIPE_OPTION) {
      m->pipefail = op->value != 0;
      current = (act_completion_t){0};
      continue;
    }
    if (op->kind == ACT_PIPELINE) {
      shell_dep_error_t st = act_pipe_shape(p, body, op->end);
      if (st != SHELL_DEP_OK)
        return st;
      if (!p->io || m->worker)
        return SHELL_DEP_EUNMODELED;
      act_pipe_run_t run = {.pipefail = m->pipefail,
                            .count = op->end - body,
                            .negated = op->negated};
      unsigned group = ++m->report.pipelines;
      run.identity = group;
      run.site = op->site;
      if (p->before_pipeline) {
        st = p->before_pipeline(m->context, &run);
        if (st != SHELL_DEP_OK)
          return st;
      }
      shell_act_fds_t caller = m->fds;
      for (unsigned j = 0; j < run.count; j++) {
        m->fds = caller;
        act_pipe_bind(&m->fds, group, j, run.count);
        act_completion_t leaf = current;
        shell_act_stage_t stage = {.site = op->site,
                                   .identity = group,
                                   .number = j + 1,
                                   .count = run.count,
                                   .pipefail = run.pipefail,
                                   .negated = run.negated};
        unsigned before = m->report.setup_failures;
        m->readers = m->writers = 0;
        m->stage = &stage;
        if (p->stage_scope)
          p->stage_scope(m->context, &stage);
        st = walk(m, body + j, body + j + 1,
                  context.tested || j + 1 < run.count, iterator, &leaf);
        if (p->stage_scope)
          p->stage_scope(m->context, NULL);
        m->stage = NULL;
        m->fds = caller;
        if (st != SHELL_DEP_OK)
          return st;
        if (leaf.reason == ACT_HANDOFF)
          run.handoffs |= 1u << j;
        else if (leaf.reason == ACT_IMAGE_ERROR)
          run.image_failed |= 1u << j;
        else if (leaf.reason != ACT_FALLTHROUGH)
          return SHELL_DEP_EUNMODELED;
        if (m->report.setup_failures != before)
          run.setup_failed |= 1u << j;
        run.readers[j] = m->readers;
        run.writers[j] = m->writers;
        run.requests[j] = leaf.producer;
        run.bytes[j] = leaf.byte;
        ++m->report.stages;
      }
      act_pipe_finish(&run);
      previous_end = op->end;
      m->report.last_pipeline = run;
      m->report.masked_pipelines += run.masked;
      if (p->on_pipeline) {
        st = p->on_pipeline(m->context, &run);
        if (st != SHELL_DEP_OK)
          return st;
      }
      raw = run.raw;
      forwarded = run.requests[run.selected - 1u];
      goto complete_command;
    } else if (op->kind == ACT_LOCAL_FLAGS) {
      unsigned d = m->stack.depth;
      if (!d || m->local_flags[d])
        return SHELL_DEP_EUNMODELED;
      m->local_pipefail[d] = m->pipefail;
      m->local_flags[d] = 1u | (m->options & SHELL_ACT_OFF);
      current = (act_completion_t){0};
      continue;
    }
    if (op->kind == ACT_TRAP) {
      if (m->worker)
        return SHELL_DEP_EUNMODELED;
      act_action_kind_t kind = (act_action_kind_t)op->value;
      m->registration.action =
          (act_action_t){.kind = kind, .command = op->head, .site = op->site};
      m->registration.count =
          kind == ACT_EXIT_LIST
              ? op->count
              : (kind == ACT_EXIT_CAPTURE || kind == ACT_EXIT_LOOKUP ? 1u : 0u);
      shell_dep_error_t st = SHELL_DEP_OK;
      for (unsigned j = 0; j < m->registration.count; ++j) {
        const act_word_t *w = p->words + op->words + j;
        act_action_t a = m->registration.action;
        a.kind = kind == ACT_EXIT_LIST ? (act_action_kind_t)w->index : kind;
        a.protected_value = w->limited;
        a.name = w->bytes;
        act_registration_t *slot = m->registration.slots + j;
        if (w->role == ACT_RESULT && w->limited) {
          a.kind = ACT_EXIT_CAPTURE;
          *slot = (act_registration_t){.action = a,
                                       .known = true,
                                       .status = true,
                                       .source = current.forwarded};
          st = exit_number(p, current.byte, &slot->registered);
          if (st)
            return st;
          continue;
        }
        if (w->role == ACT_COMPOSED || w->role == ACT_SIZE ||
            w->role == ACT_COUNT || w->role == ACT_RESULT ||
            w->role == ACT_CHOICE || w->role == ACT_MATCH ||
            w->role == ACT_VECTOR || w->role == ACT_VALUES ||
            w->role == ACT_KEYS || w->role == ACT_ELEMENT) {
          a.name = (shell_source_span_t){0};
          a.kind = ACT_EXIT_LOOKUP;
          *slot = (act_registration_t){.action = a, .window = w};
          continue;
        }
        if (w->other_index) {
          if (m->reading || (!frame && a.kind == ACT_EXIT_CAPTURE))
            return SHELL_DEP_EUNMODELED;
          *slot = (act_registration_t){.action = a};
          st = exit_positional(frame, (unsigned)w->other_index, slot);
          if (st)
            return st;
          if (a.kind == ACT_EXIT_LOOKUP)
            continue;
          if (!slot->known ||
              (w->limited ? memchr(p->source + slot->registered.start, 39,
                                   slot->registered.length) != NULL
                          : !atom(p->source, slot->registered)))
            return SHELL_DEP_EUNMODELED;
          continue;
        }
        if (a.kind == ACT_EXIT_LITERAL) {
          *slot = (act_registration_t){
              .action = a, .registered = w->bytes, .known = true};
          continue;
        }
        const act_binding_t *b = act_lookup(&m->jobs, p->source, a.name);
        if (a.kind == ACT_EXIT_CAPTURE && b && b->kind == ACT_BIND_RESULT &&
            !b->result.width) {
          *slot = (act_registration_t){.action = a,
                                       .known = true,
                                       .status = true,
                                       .source = b->result.source};
          st = exit_number(p, b->result.byte, &slot->registered);
          if (st)
            return st;
          continue;
        }
        st = act_register(&m->jobs, p->source, &a, slot);
        if (st)
          return st;
      }
      ++m->report.action_writes;
      shell_act_install_t *t = &m->registration.install;
      *t = (shell_act_install_t){
          .kind = kind == ACT_EXIT_DEFAULT  ? SHELL_ACT_TRAP_RESET
                  : kind == ACT_EXIT_IGNORE ? SHELL_ACT_TRAP_IGNORE
                                            : SHELL_ACT_TRAP_INSTALL,
          .site = op->site,
          .command = op->head,
          .serial = m->report.action_writes,
          .step = m->report.steps,
          .requests = m->report.requests,
          .activation = m->activations[m->stack.depth],
          .depth = m->stack.depth,
          .pass = m->iteration ? m->iteration->id : 0,
          .dispatch = m->dispatch ? m->dispatch->identity : 0,
          .arm = m->dispatch ? m->dispatch->entry : 0,
          .cwd = m->jobs.cwd,
          .mask_known = m->jobs.creation != 0,
          .mask = m->jobs.creation ? m->jobs.creation - 1u : 0,
          .words = m->registration.count};
      for (unsigned j = 0; j < t->words; ++j) {
        const act_registration_t *b = m->registration.slots + j;
        if (b->action.kind == ACT_EXIT_CAPTURE)
          t->captured |= 1u << j;
        if (b->action.kind == ACT_EXIT_LOOKUP)
          t->late |= 1u << j;
        if (b->window &&
            (b->window->role == ACT_VECTOR || b->window->role == ACT_VALUES ||
             b->window->role == ACT_KEYS ||
             (b->window->role == ACT_MATCH && b->window->limited)))
          t->vectors |= 1u << j;
      }
      if (p->on_install) {
        st = p->on_install(m->context, t, m->registration.slots);
        if (st)
          return st;
      }
      current = (act_completion_t){.byte = op->negated ? 1u : 0u};
      continue;
    }
    if (op->kind == ACT_DUP_WRITER || op->kind == ACT_MOVE_WRITER) {
      shell_dep_error_t st = act_writer_duplicate(&m->jobs, p->source, op->head,
                                                  op->descriptor_source,
                                                  op->kind == ACT_MOVE_WRITER);
      if (st != SHELL_DEP_OK)
        return st;
      current = (act_completion_t){0};
      continue;
    }
    if (op->kind == ACT_WRITER || op->kind == ACT_CLOSE_WRITER) {
      shell_dep_error_t st;
      if (op->kind == ACT_CLOSE_WRITER)
        st = act_writer_close(&m->jobs, p->source, op->head);
      else {
        if (!m->jobs.pipe.child ||
            !same(p->source, p->coprocess, p->words[op->words].bytes))
          return SHELL_DEP_EUNMODELED;
        st = act_writer_bind(&m->jobs, p->source, op->head, 1u);
      }
      if (st != SHELL_DEP_OK)
        return st;
      current = (act_completion_t){0};
      continue;
    }
    if (op->kind == ACT_ARRAY_ERASE) {
      shell_dep_error_t st =
          act_array_erase(&m->jobs, p->source, op->prefix, args);
      if (st != SHELL_DEP_OK)
        return st;
      binding_event(m, op->head);
      current = (act_completion_t){0};
      continue;
    }
    if (op->kind == ACT_UNSET) {
      const act_binding_t *b = act_lookup(&m->jobs, p->source, op->head);
      if (b) {
        if (b->scope || m->jobs.pipe.child)
          return SHELL_DEP_EUNMODELED;
        if (b->kind == ACT_BIND_ARRAY)
          act_array_release(&m->jobs, b->token);
        m->jobs.saved[b - m->jobs.saved] =
            (act_binding_t){.name = op->head, .kind = ACT_BIND_UNSET};
      } else if (p->choices || p->numbers) {
        if (m->jobs.pipe.child)
          return SHELL_DEP_EUNMODELED;
        shell_dep_error_t st = act_store(
            &m->jobs, p->source,
            (act_binding_t){.name = op->head, .kind = ACT_BIND_UNSET});
        if (st != SHELL_DEP_OK)
          return st;
      }
      binding_event(m, op->head);
      current = (act_completion_t){0};
      continue;
    }
    if (op->kind == ACT_ATTRIBUTE) {
      for (unsigned j = 0; j < op->count; ++j) {
        shell_source_span_t name = p->words[op->words + j].bytes;
        shell_dep_error_t st =
            act_export(&m->jobs, p->source, name, op->value != 0);
        if (st == SHELL_DEP_OK)
          binding_event(m, name);
        if (st != SHELL_DEP_OK)
          return st;
      }
      current = (act_completion_t){0};
      continue;
    }
    if (op->kind == ACT_ARRAY_BUILD || op->kind == ACT_ARRAY_MERGE ||
        op->kind == ACT_ARRAY_LOCAL || op->kind == ACT_ARRAY_WRITE) {
      shell_dep_error_t st =
          act_array_build(&m->jobs, p, op, args, frame, m->stack.depth);
      if (st != SHELL_DEP_OK)
        return st;
      binding_event(m, op->head);
      current = (act_completion_t){0};
      continue;
    }
    if (op->kind == ACT_CAPTURE_PWD) {
      shell_source_span_t value = m->jobs.cwd;
      if (!value.length)
        return SHELL_DEP_EUNMODELED;
      unsigned lost;
      shell_dep_error_t st =
          shell_act_capture(p->source, p->bank_size, value, &value, &lost);
      if (st)
        return st;
      act_binding_t b = {.name = op->capture, .value = value};
      st = op->declare_capture
               ? act_declare(&m->jobs, p->source, b, m->stack.depth)
               : act_store(&m->jobs, p->source, b);
      if (!st && op->exporting)
        st = act_export(&m->jobs, p->source, op->capture, true);
      if (st)
        return st;
      ++m->report.captures;
      m->report.captured_bytes += (uint64_t)m->jobs.cwd.length + 1u;
      m->report.trimmed += (uint64_t)lost + 1u;
      write_event(m, op, op->capture, (shell_source_span_t){0},
                  (uint64_t)lost + 1u, 0);
      binding_event(m, op->capture);
      current = (act_completion_t){0};
      continue;
    }
    if (op->kind == ACT_CAPTURE_PRINT) {
      act_values_t values;
      shell_dep_error_t st =
          act_expand_bound(&m->jobs, p->source, p->words + op->words, op->count,
                           args, iterator, &values);
      if (st != SHELL_DEP_OK)
        return st;
      shell_source_span_t value;
      if (!values.count)
        return SHELL_DEP_EUNMODELED;
      unsigned first = values.fields[0].length == 2 &&
                       !memcmp(p->source + values.fields[0].start, "--", 2);
      if (first == values.count)
        return SHELL_DEP_EUNMODELED;
      shell_source_span_t format = values.fields[first];
      unsigned escapes = 0;
      while (format.length >= 2 &&
             !memcmp(p->source + format.start + format.length - 2u, "\\n", 2)) {
        format.length -= 2;
        ++escapes;
      }
      if (escapes && values.count - first > 2)
        return SHELL_DEP_EUNMODELED;
      if (!format.length && escapes)
        value = format;
      else if (!values.fields[first].length ||
               (!first && p->source[format.start] == '-') ||
               !scalar_format(p->source, format, values.fields + first + 1,
                              values.count - first - 1, &value))
        return SHELL_DEP_EUNMODELED;
      unsigned lost;
      st = shell_act_capture(p->source, (size_t)value.start + value.length,
                             value, &value, &lost);
      if (st != SHELL_DEP_OK)
        return st;
      act_binding_t captured = {.name = op->capture, .value = value};
      st = op->declare_capture
               ? act_declare(&m->jobs, p->source, captured, m->stack.depth)
               : act_store(&m->jobs, p->source, captured);
      if (st == SHELL_DEP_OK && op->exporting)
        st = act_export(&m->jobs, p->source, op->capture, true);
      if (st != SHELL_DEP_OK)
        return st;
      m->report.captures++;
      m->report.captured_bytes += (uint64_t)value.length + lost + escapes;
      m->report.trimmed += (uint64_t)lost + escapes;
      write_event(m, op, op->capture, values.fields[first],
                  (uint64_t)lost + escapes, values.count - first - 1);
      binding_event(m, op->capture);
      current = (act_completion_t){0};
      continue;
    }
    if (op->kind == ACT_PRINT_SET) {
      act_values_t values;
      shell_dep_error_t st =
          act_expand_bound(&m->jobs, p->source, p->words + op->words, op->count,
                           args, iterator, &values);
      if (st != SHELL_DEP_OK)
        return st;
      if (values.count < 3)
        return SHELL_DEP_EUNMODELED;
      unsigned format = 2;
      if (values.fields[2].length == 2 &&
          !memcmp(p->source + values.fields[2].start, "--", 2))
        format++;
      else if (values.fields[2].length &&
               p->source[values.fields[2].start] == '-')
        return SHELL_DEP_EUNMODELED;
      if (values.count <= format)
        return SHELL_DEP_EUNMODELED;
      shell_source_span_t name = values.fields[1], fmt;
      if (!identifier(p->source, name) ||
          !shell_builtin_plain_scalar_name(p->source + name.start,
                                           name.length) ||
          !scalar_format(p->source, values.fields[format],
                         values.fields + format + 1, values.count - format - 1,
                         &fmt))
        return SHELL_DEP_EUNMODELED;
      st = act_store(&m->jobs, p->source,
                     (act_binding_t){.name = name, .value = fmt});
      if (st != SHELL_DEP_OK)
        return st;
      write_event(m, op, name, values.fields[format], 0,
                  values.count - format - 1);
      binding_event(m, name);
      current = (act_completion_t){.byte = op->negated};
      continue;
    }
    if (op->kind == ACT_SHADOW) {
      act_values_t names;
      shell_dep_error_t expand =
          act_expand_bound(&m->jobs, p->source, p->words + op->words, op->count,
                           args, iterator, &names);
      if (expand != SHELL_DEP_OK)
        return expand;
      if (names.count <= op->value)
        return SHELL_DEP_EUNMODELED;
      for (unsigned j = op->value; j < names.count; j++) {
        shell_source_span_t name = names.fields[j];
        if (!identifier(p->source, name) ||
            !shell_builtin_plain_scalar_name(p->source + name.start,
                                             name.length))
          return SHELL_DEP_EUNMODELED;
        const act_binding_t *b = act_lookup(&m->jobs, p->source, name);
        if (b && b->kind == ACT_BIND_ARRAY)
          return SHELL_DEP_EUNMODELED;
        if (!b || b->scope != m->stack.depth) {
          act_binding_t local = {.name = name, .kind = ACT_BIND_UNSET};
          if (op->value) {
            if (!b || b->latent ||
                (b->kind != ACT_BIND_BYTES && b->kind != ACT_BIND_RESULT &&
                 b->kind != ACT_BIND_UNSET))
              return SHELL_DEP_EUNMODELED;
            local = *b;
            local.name = name;
          }
          shell_dep_error_t st =
              act_declare(&m->jobs, p->source, local, m->stack.depth);
          if (st != SHELL_DEP_OK)
            return st;
          binding_event(m, name);
        }
        if (op->exporting) {
          shell_dep_error_t export_status =
              act_export(&m->jobs, p->source, name, true);
          if (export_status != SHELL_DEP_OK)
            return export_status;
        }
      }
      current = (act_completion_t){.byte = op->negated};
      continue;
    }
    if (op->kind == ACT_ASSIGN || op->kind == ACT_LOCAL) {
      const act_word_t *rhs = p->words + op->words;
      act_word_t selected;
      if (rhs->role == ACT_CALC) {
        shell_arithmetic_for_result_t value;
        shell_dep_error_t st = number_sequence(
            m, rhs->bytes, SHELL_ARITH_FOR_INITIALIZE,
            (act_number_frame_t){
                .args = args, .byte = current.byte, .mode = m->mode},
            &value);
        if (st)
          return st;
        selected = (act_word_t){0};
        st = act_number_span(p->numbers, value.value, &selected.bytes);
        if (st)
          return st;
        rhs = &selected;
      }
      if (rhs->role == ACT_CHOICE) {
        shell_dep_error_t st =
            act_choose(&m->jobs, p->source, *rhs, args, &selected);
        if (st != SHELL_DEP_OK)
          return st;
        rhs = &selected;
      }
      act_binding_t b = {.name = op->head};
      if (rhs->role == ACT_NAMED &&
          act_drain_pid(&m->jobs, p->source, rhs->bytes)) {
        if (op->exporting)
          return SHELL_DEP_EUNMODELED;
        shell_dep_error_t capture =
            act_drain_capture(&m->jobs, p->source, op->head, rhs->bytes);
        if (capture != SHELL_DEP_OK)
          return capture;
        current = (act_completion_t){0};
        continue;
      }
      if (rhs->role == ACT_MEMBER) {
        act_member_t v;
        shell_dep_error_t selected_status = act_member(
            &m->report.last_pipeline, previous_end && previous_end == body - 1u,
            op->stage_index, op->stage_reverse, op->stage_count, &v);
        if (selected_status != SHELL_DEP_OK)
          return selected_status;
        b.kind = ACT_BIND_RESULT;
        b.result.byte = v.byte;
        b.result.source = v.source;
        b.result.pipeline = v.pipeline;
        b.result.stage = v.stage;
        b.result.width = op->stage_count;
      } else if (rhs->role == ACT_RESULT) {
        b.kind = ACT_BIND_RESULT;
        b.result.byte = current.byte;
        b.result.joined = current.joined;
        b.result.source = current.forwarded;
      } else if (rhs->role == ACT_ELEMENT) {
        const act_cell_t *origin;
        shell_dep_error_t st = act_project_cell(&m->jobs, p->source, *rhs, args,
                                                &b.value, &origin);
        if (st)
          return st;
        if (origin) {
          b.row = origin->row;
          b.match = origin->match;
          b.supplier = origin->supplier;
        }
      } else if (rhs->role == ACT_NAMED) {
        const act_binding_t *source =
            act_lookup(&m->jobs, p->source, rhs->bytes);
        if (source && source->kind == ACT_BIND_UNSET && !source->latent &&
            p->parser && same(p->source, rhs->bytes, p->parser->optarg)) {
          b = (act_binding_t){.value = {rhs->bytes.start, 0}};
        } else {
          if (!source || source->kind == ACT_BIND_ARRAY ||
              source->kind == ACT_BIND_UNSET)
            return SHELL_DEP_EUNMODELED;
          b = *source;
        }
        b.name = op->head;
      } else {
        act_values_t expanded;
        shell_dep_error_t st = act_expand_bound(&m->jobs, p->source, rhs, 1,
                                                args, iterator, &expanded);
        if (st != SHELL_DEP_OK)
          return st;
        if (expanded.count != 1)
          return SHELL_DEP_EUNMODELED;
        if (rhs->role == ACT_INDEX && frame &&
            args.fields == frame->values.fields + frame->offset) {
          unsigned slot = frame->offset + (unsigned)rhs->index - 1u;
          b.supplier = frame->trace.suppliers[slot];
          b.match = frame->trace.matches[slot];
          b.row = frame->trace.rows[slot];
        }
        if (rhs->role == ACT_MATCH)
          b.match = act_match_ref(&m->jobs, rhs, 0);
        b.value = expanded.fields[0];
        if (rhs->role == ACT_INDEX && frame && frame->trace.count) {
          act_globs_t projected = {0};
          st = act_forward(&frame->trace, frame->offset, *rhs, args, 1, 1,
                           &projected);
          if (st != SHELL_DEP_OK)
            return st;
          if (projected.used)
            b.origin = projected.events[0];
        }
      }
      shell_dep_error_t st =
          op->kind == ACT_LOCAL
              ? act_declare(&m->jobs, p->source, b, m->stack.depth)
              : act_store(&m->jobs, p->source, b);
      if (st == SHELL_DEP_OK && op->exporting)
        st = act_export(&m->jobs, p->source, op->head, true);
      if (st == SHELL_DEP_OK)
        binding_event(m, op->head);
      if (st != SHELL_DEP_OK)
        return st;
      current = (act_completion_t){0};
      continue;
    }
    if (op->kind == ACT_WAIT || op->kind == ACT_SAVE_JOB) {
      if (m->worker || (m->stack.depth && op->kind == ACT_SAVE_JOB))
        return SHELL_DEP_EUNMODELED;
      shell_dep_error_t st;
      if (op->kind == ACT_SAVE_JOB) {
        st = act_save_job(&m->jobs, p->source, op->head,
                          p->words[op->words].bytes);
        raw = 0;
      } else {
        shell_source_span_t selected[SHELL_ACT_ARGS];
        for (unsigned j = 0; j < op->count; ++j)
          selected[j] = p->words[op->words + j].bytes;
        act_completion_t joined;
        uint32_t prior = m->jobs.live;
        uint32_t eligible = 0;
        if (op->next_job) {
          if (!op->count)
            eligible = prior;
          for (unsigned j = 0; j < op->count; ++j) {
            unsigned token;
            st = act_select_job(&m->jobs, p->source, selected[j], &token);
            if (st)
              return st;
            eligible |= UINT32_C(1) << (token - 1);
          }
          st = next_completion(m, eligible, &joined);
        } else
          st = act_wait_boundary(&m->jobs, p->source, selected, op->count,
                                 &joined);
        if (st != SHELL_DEP_OK)
          return st;
        if (joined.reason == ACT_BLOCKED) {
          m->report.wait_site = op->site;
          *out = joined;
          return SHELL_DEP_OK;
        }
        if (op->wait_name.length) {
          const act_binding_t *b =
              act_lookup(&m->jobs, p->source, op->wait_name);
          if (b && (b->exported || b->kind == ACT_BIND_ARRAY))
            return SHELL_DEP_EUNMODELED;
          act_binding_t set = {.name = op->wait_name,
                               .kind = joined.joined ? ACT_BIND_JOB
                                                     : ACT_BIND_UNSET,
                               .token = joined.joined};
          st = act_store(&m->jobs, p->source, set);
          if (st)
            return st;
          binding_event(m, op->wait_name);
        }
        ++m->report.joins;
        m->report.last_join =
            (shell_act_join_t){.site = op->site,
                               .destination = op->wait_name,
                               .next = op->next_job,
                               .eligible = eligible,
                               .owner = joined.joined,
                               .raw = joined.byte,
                               .retired = prior & ~m->jobs.live};
        if (p->on_retire)
          p->on_retire(m->context, p->source, &m->report.last_join,
                       m->report.requests);
        if (p->on_join)
          p->on_join(m->context, prior & ~m->jobs.live, op->site,
                     m->report.requests);
        raw = joined.byte;
      }
      if (st != SHELL_DEP_OK)
        return st;
      current = act_complete(op->negated ? !raw : raw, p->errexit,
                             context.tested, false);
      if (op->kind == ACT_WAIT && !op->negated)
        current.joined = m->report.last_join.owner;
      if (current.reason == ACT_ABORT)
        break;
      continue;
    }
    if (op->kind == ACT_TERMINATE_VALUE || op->kind == ACT_RETURN_VALUE) {
      const act_word_t *word = p->words + op->words;
      act_word_t chosen;
      if (word->role == ACT_CHOICE) {
        shell_dep_error_t pick =
            act_choose(&m->jobs, p->source, *word, args, &chosen);
        if (pick != SHELL_DEP_OK)
          return pick;
        word = &chosen;
      }
      const act_binding_t *saved =
          word->role == ACT_NAMED ? act_lookup(&m->jobs, p->source, word->bytes)
                                  : NULL;
      if (word->role == ACT_MEMBER) {
        act_member_t chosen_member;
        shell_dep_error_t pick = act_member(
            &m->report.last_pipeline, previous_end && previous_end == body - 1u,
            op->stage_index, op->stage_reverse, op->stage_count,
            &chosen_member);
        if (pick != SHELL_DEP_OK)
          return pick;
        raw = chosen_member.byte;
        forwarded = chosen_member.source;
      } else if (word->role == ACT_RESULT) {
        raw = current.byte;
        joined_token = current.joined;
        forwarded = current.forwarded;
      } else if (saved && saved->kind == ACT_BIND_RESULT) {
        raw = saved->result.byte;
        joined_token = saved->result.joined;
        forwarded = saved->result.source;
      } else {
        act_values_t values;
        shell_dep_error_t st =
            act_expand_bound(&m->jobs, p->source, p->words + op->words, 1, args,
                             iterator, &values);
        if (st != SHELL_DEP_OK)
          return st;
        if (values.count != 1)
          return SHELL_DEP_EUNMODELED;
        st = act_status_operand(p->source, values.fields[0], &raw);
        if (st != SHELL_DEP_OK)
          return st;
      }
    }
    if (op->kind == ACT_TERMINATE_LAST || op->kind == ACT_TERMINATE_BYTE ||
        op->kind == ACT_TERMINATE_VALUE) {
      if (!m->worker) {
        m->exit_depth = m->stack.depth;
        m->exit_activation = m->activations[m->exit_depth];
      }
      current = (act_completion_t){
          .byte = op->kind == ACT_TERMINATE_LAST ? current.byte : raw,
          .forwarded =
              op->kind == ACT_TERMINATE_LAST ? current.forwarded : forwarded,
          .reason = ACT_TERMINATE};
      break;
    }
    if (op->kind == ACT_RETURN_BYTE || op->kind == ACT_RETURN_LAST ||
        op->kind == ACT_RETURN_VALUE) {
      if (!m->stack.depth && !m->reading)
        return SHELL_DEP_EUNMODELED;
      if (op->kind == ACT_RETURN_LAST)
        raw = current.byte;
      if (op->kind == ACT_RETURN_LAST)
        joined_token = current.joined;
      unsigned origin = current.forwarded;
      current = act_complete(raw, p->errexit, context.tested, true);
      current.joined = joined_token;
      current.forwarded = op->kind == ACT_RETURN_LAST ? origin : forwarded;
      break;
    }
    if (op->kind == ACT_BREAK || op->kind == ACT_CONTINUE) {
      unsigned level = op->value;
      if (op->count && p->words[op->words].role != ACT_LITERAL) {
        unsigned requested;
        shell_dep_error_t st = control_count(m, op, args, iterator, &requested);
        if (st != SHELL_DEP_OK)
          return st;
        if (!requested)
          return SHELL_DEP_EUNMODELED;
        if (requested < level)
          level = requested;
      }
      current = (act_completion_t){
          .reason = op->kind == ACT_BREAK ? ACT_BREAKING : ACT_CONTINUING,
          .levels = level};
      break;
    }
    if (op->kind == ACT_CASE) {
      const act_binding_t *captured = NULL;
      act_subject_t selector = {0};
      char composite[ACT_CASE_BYTES];
      shell_dep_error_t st;
      if (op->stage_index) {
        const shell_act_pipeline_t *last = &m->report.last_pipeline;
        act_member_t selected;
        st = act_member(last, previous_end && previous_end == body - 1u,
                        op->stage_index, op->stage_reverse, op->stage_count,
                        &selected);
        if (st != SHELL_DEP_OK)
          return st;
        act_status_subject(selected.byte, &selector);
      } else if (op->arity_subject)
        act_status_subject((unsigned char)args.count, &selector);
      else if (op->status_subject)
        act_status_subject(current.byte, &selector);
      else if (op->count) {
        selector.bindings = &m->jobs;
        selector.positional = args;
        selector.live_status = current.byte;
        selector.mode = m->mode;
        st = act_case_render(p, op->words, op->count, &selector, composite,
                             &selector.length);
        if (st)
          return st;
        selector.bytes = composite;
      } else {
        const act_word_t *input = p->words + op->words;
        act_word_t chosen;
        if (input->role == ACT_CHOICE) {
          st = act_choose(&m->jobs, p->source, *input, args, &chosen);
          if (st != SHELL_DEP_OK)
            return st;
          input = &chosen;
        }
        if (input->role == ACT_NAMED)
          captured = act_lookup(&m->jobs, p->source, input->bytes);
        if (input->role == ACT_SIZE) {
          const act_array_t *map =
              act_array_get(&m->jobs, p->source, input->bytes);
          if (!map)
            return SHELL_DEP_EUNMODELED;
          act_status_subject((unsigned char)map->count, &selector);
          st = SHELL_DEP_OK;
        } else if (captured && captured->kind == ACT_BIND_RESULT) {
          act_status_subject(captured->result.byte, &selector);
          st = SHELL_DEP_OK;
        } else if ((input->role == ACT_INDEX &&
                    (unsigned)input->index > args.count) ||
                   (input->role == ACT_NAMED && known_unset(m, input->bytes))) {
          selector = (act_subject_t){.bytes = ""};
          st = SHELL_DEP_OK;
        } else
          st = act_subject(p->source, &m->jobs, input, args, &selector);
        if (st != SHELL_DEP_OK)
          return st;
      }
      shell_act_case_t active = {.outer = m->dispatch,
                                 .identity = ++m->report.dispatches,
                                 .site = op->site,
                                 .subject = selector.bytes,
                                 .length = selector.length,
                                 .incoming = current.byte,
                                 .producer = current.producer,
                                 .forwarded = current.forwarded,
                                 .status_subject = op->status_subject};
      if (captured && captured->kind == ACT_BIND_BYTES)
        active.matched = captured->match.identity;
      if (!op->count && !op->status_subject && !op->arity_subject &&
          !op->stage_index && p->words[op->words].role == ACT_MATCH)
        active.matched =
            act_match_ref(&m->jobs, p->words + op->words, 0).identity;
      if (captured && captured->kind == ACT_BIND_BYTES) {
        if (captured->argument)
          active.parsed_argument = captured->parsed;
        else
          active.parsed_option = captured->parsed;
      }
      active.activation = m->activations[m->stack.depth];
      active.child = m->child ? m->child->identity : 0;
      active.worker = m->worker;
      active.iteration = m->iteration;
      if (op->status_subject)
        active.joined = current.joined;
      if (captured && captured->kind == ACT_BIND_RESULT) {
        active.saved_subject = !captured->result.width;
        active.saved_width = captured->result.width;
        active.saved_pipeline = captured->result.pipeline;
        active.saved_stage = captured->result.stage;
        active.joined = captured->result.joined;
        active.saved_byte = captured->result.byte;
        active.saved_source = captured->result.source;
      }
      if (op->stage_index && !op->stage_count) {
        const shell_act_pipeline_t *last = &m->report.last_pipeline;
        active.pipeline = last->identity;
        active.stage = op->stage_reverse ? last->count - op->stage_index + 1u
                                         : op->stage_index;
        active.stage_producer = last->requests[active.stage - 1u];
      }
      unsigned at;
      selector.bindings = &m->jobs;
      selector.probes = &m->report.probes;
      selector.positional = args;
      selector.live_status = current.byte;
      selector.mode = m->mode;
      st = act_next_arm(p, body, op->end, &selector, &at);
      if (st != SHELL_DEP_OK)
        return st;
      raw = 0;
      act_completion_t branch = current;
      while (at < op->end) {
        const act_op_t *arm = p->ops + at;
        active.previous_arm = active.arm;
        active.retested = active.entry != 0 && !active.forced;
        active.current_header = arm->head;
        if (!active.forced)
          active.selected_header = arm->head;
        active.arm = arm->site;
        ++active.entry;
        ++m->report.arms;
        if (active.forced)
          ++m->report.forced_arms;
        m->dispatch = &active;
        st = walk(m, at + 1u, arm->end, context.tested, iterator, &branch);
        m->dispatch = active.outer;
        if (st != SHELL_DEP_OK)
          return st;
        if (p->on_arm_end && branch.reason != ACT_BLOCKED)
          p->on_arm_end(m->context, &active, m->report.requests,
                        arm->end == at + 1u ? (act_completion_t){0} : branch);
        if (branch.reason != ACT_FALLTHROUGH) {
          if (p->on_case_end && branch.reason != ACT_BLOCKED)
            p->on_case_end(m->context, &active, m->report.requests);
          *out = branch;
          return SHELL_DEP_OK;
        }
        raw = arm->end == at + 1u ? 0 : branch.byte;
        joined_token = arm->end == at + 1u ? 0 : branch.joined;
        forwarded = arm->end == at + 1u ? 0 : branch.forwarded;
        if (arm->value == ACT_ARM_STOP)
          break;
        active.forced = arm->value == ACT_ARM_FORCE;
        at = arm->end;
        if (arm->value == ACT_ARM_RETEST) {
          selector.mode = m->mode;
          if (frame)
            selector.positional =
                (shell_act_args_t){frame->values.fields + frame->offset,
                                   frame->values.count - frame->offset};
          if (m->reading && m->read_depth == m->stack.depth &&
              (m->temporary || !m->inherited_frame))
            selector.positional = m->read_args;
          selector.live_status = branch.byte;
          st = act_next_arm(p, at, op->end, &selector, &at);
          if (st != SHELL_DEP_OK)
            return st;
        }
      }
      if (p->on_case_end)
        p->on_case_end(m->context, &active, m->report.requests);
    } else if (op->kind == ACT_IF) {
      act_completion_t branch = current;
      shell_dep_error_t st =
          walk(m, body, op->then_start, true, iterator, &branch);
      if (st != SHELL_DEP_OK)
        return st;
      if (branch.reason != ACT_FALLTHROUGH) {
        *out = branch;
        return SHELL_DEP_OK;
      }
      unsigned from = branch.byte ? op->else_start : op->then_start,
               until = branch.byte ? op->end : op->else_start;
      shell_act_decision_t selected = {.outer = m->decision,
                                       .site = op->site,
                                       .identity = ++m->report.decisions,
                                       .matched = branch.matched,
                                       .parsed = branch.parsed,
                                       .joined = branch.joined,
                                       .producer = branch.forwarded,
                                       .compared = branch.compared,
                                       .status = branch.byte,
                                       .positive = !branch.byte};
      if (from < until) {
        m->decision = &selected;
        st = walk(m, from, until, context.tested, iterator, &branch);
        m->decision = selected.outer;
        if (st == SHELL_DEP_OK && p->on_branch && branch.reason != ACT_BLOCKED)
          p->on_branch(m->context, &selected, m->report.requests, branch);
        if (st != SHELL_DEP_OK)
          return st;
        if (branch.reason != ACT_FALLTHROUGH) {
          *out = branch;
          return SHELL_DEP_OK;
        }
        raw = branch.byte;
        joined_token = branch.joined;
        forwarded = branch.forwarded;
      } else {
        raw = 0;
        if (p->on_branch)
          p->on_branch(m->context, &selected, m->report.requests,
                       (act_completion_t){0});
      }
    } else if (op->kind == ACT_COUNTED) {
      shell_arithmetic_for_control_t ctl;
      if (!shell_arithmetic_for_control_begin((uint16_t)(current.byte + 1u),
                                              &ctl))
        return SHELL_DEP_EUNMODELED;
      shell_act_iteration_t visit = {
          .owner = ++m->report.loops, .site = op->site, .outer = m->iteration};
      act_completion_t edge = current;
      visit.invocation = m->call          ? m->call->entry
                         : p->positionals ? *p->positionals
                                          : (shell_act_args_t){0};
      unsigned array_epoch = m->jobs.array_clock;
      while (ctl.phase != SHELL_ARITH_FOR_CONTROL_DONE) {
        if (ctl.phase != SHELL_ARITH_FOR_CONTROL_BODY) {
          if (m->report.steps == ACT_STEPS)
            return SHELL_DEP_ETRUNC;
          ++m->report.steps;
          shell_arithmetic_for_phase_t phase =
              ctl.phase == SHELL_ARITH_FOR_CONTROL_INITIALIZE
                  ? SHELL_ARITH_FOR_INITIALIZE
              : ctl.phase == SHELL_ARITH_FOR_CONTROL_ADVANCE
                  ? SHELL_ARITH_FOR_ADVANCE
                  : SHELL_ARITH_FOR_CONDITION;
          if (phase == SHELL_ARITH_FOR_CONDITION)
            ++m->report.guard_visits;
          shell_arithmetic_for_result_t value;
          /* set -- and shift in the body change the next header expansion. */
          if (m->reading && m->read_depth == m->stack.depth &&
              (m->temporary || !m->inherited_frame))
            args = m->read_args;
          else if (frame)
            args = (shell_act_args_t){frame->values.fields + frame->offset,
                                      frame->values.count - frame->offset};
          unsigned before = m->report.number_writes;
          shell_dep_error_t st = number_sequence(
              m, p->words[op->words + phase].bytes, phase,
              (act_number_frame_t){
                  .args = args, .byte = edge.byte, .mode = m->mode},
              &value);
          if (st)
            return st;
          if (phase == SHELL_ARITH_FOR_CONDITION)
            visit.guard_writes = m->report.number_writes - before;
          if (phase == SHELL_ARITH_FOR_ADVANCE)
            visit.advance_writes = m->report.number_writes - before;
          visit.counted = true;
          if (phase == SHELL_ARITH_FOR_INITIALIZE && value.store) {
            shell_source_span_t init = p->words[op->words].bytes;
            if (!memchr(p->source + init.start, ',', init.length))
              visit.counter = (shell_source_span_t){
                  (unsigned)(value.update.name - p->source),
                  (unsigned)value.update.name_length};
          }
          if (p->counter_name.length)
            visit.counter = p->counter_name;
          if (phase == SHELL_ARITH_FOR_CONDITION || p->on_counter)
            act_counter_sample(&m->jobs, p->source, &visit);
          if (p->counter_array.length && p->on_counter &&
              phase != SHELL_ARITH_FOR_ADVANCE) {
            const act_array_t *domain =
                act_array_get(&m->jobs, p->source, p->counter_array);
            if (phase == SHELL_ARITH_FOR_INITIALIZE && domain) {
              visit.domain_known = true;
              visit.watched_population = domain->count;
              array_epoch = m->jobs.array_clock;
            }
            visit.domain_stable =
                domain && domain->count == visit.watched_population;
            if (visit.domain_stable && array_epoch != m->jobs.array_clock)
              for (unsigned j = 0; j < domain->count; ++j)
                if (domain->cells[j].version > array_epoch) {
                  visit.domain_stable = false;
                  break;
                }
          }
          if (p->on_counter) {
            st = p->on_counter(m->context, &visit, phase, &value,
                               m->report.requests);
            if (st)
              return st;
          }
          if (!shell_arithmetic_for_control_expression(&ctl, phase, &value))
            return SHELL_DEP_EUNMODELED;
          continue;
        }
        visit.counter_touched = false;
        act_watch_t watch = {m->watch, &visit, m->child, m->worker};
        m->watch = &watch;
        if (p->counter_array.length) {
          const act_array_t *map =
              act_array_get(&m->jobs, p->source, p->counter_array);
          if (!map || !visit.measured || visit.index < 0)
            return SHELL_DEP_EUNMODELED;
          const act_cell_t *cell;
          shell_dep_error_t found =
              act_array_find(map, p->source, visit.counter_value, &cell);
          if (found)
            return found;
          visit.watched_array = p->counter_array;
          visit.present = cell != NULL;
          visit.watched_cell = cell ? cell->value : (shell_source_span_t){0};
          visit.watched_version = cell ? cell->version : 0;
        }
        visit.activation = m->activations[m->stack.depth];
        visit.child = m->child ? m->child->identity : 0;
        visit.worker = m->worker;
        visit.previous_measured = visit.measured;
        visit.previous_index = visit.index;
        ++visit.pass;
        visit.id = ++m->report.iterations;
        m->iteration = &visit;
        shell_dep_error_t st =
            walk(m, body, op->end, context.tested, iterator, &edge);
        m->watch = watch.outer;
        m->iteration = visit.outer;
        if (st)
          return st;
        if (p->on_pass && edge.reason != ACT_BLOCKED)
          p->on_pass(m->context, &visit, m->worker, m->report.requests, edge);
        shell_arithmetic_for_body_transfer_t transfer =
            SHELL_ARITH_FOR_BODY_NORMAL;
        if (edge.reason == ACT_BREAKING || edge.reason == ACT_CONTINUING) {
          bool stop = loop_done(&edge);
          if (edge.reason != ACT_FALLTHROUGH) {
            *out = edge;
            return SHELL_DEP_OK;
          }
          transfer =
              stop ? SHELL_ARITH_FOR_BODY_BREAK : SHELL_ARITH_FOR_BODY_CONTINUE;
        } else if (edge.reason != ACT_FALLTHROUGH) {
          *out = edge;
          return SHELL_DEP_OK;
        }
        if (!shell_arithmetic_for_control_body(&ctl, transfer,
                                               (uint16_t)(edge.byte + 1u)))
          return SHELL_DEP_EUNMODELED;
        forwarded = edge.forwarded;
        joined_token = edge.joined;
      }
      uint16_t final;
      if (!shell_arithmetic_for_control_result(&ctl, &final) || !final)
        return SHELL_DEP_EUNMODELED;
      raw = (unsigned char)(final - 1u);
    } else if (op->kind == ACT_WHILE || op->kind == ACT_UNTIL) {
      shell_act_iteration_t visit = {
          .owner = ++m->report.loops, .site = op->site, .outer = m->iteration};
      act_completion_t edge = current;
      raw = 0;
      for (;;) {
        visit.guard = true;
        visit.id = 0;
        ++visit.pass;
        ++m->report.guard_visits;
        m->iteration = &visit;
        shell_dep_error_t st =
            walk(m, body, op->then_start, true, iterator, &edge);
        m->iteration = visit.outer;
        if (st != SHELL_DEP_OK)
          return st;
        if (edge.reason != ACT_FALLTHROUGH) {
          *out = edge;
          return SHELL_DEP_OK;
        }
        if ((edge.byte != 0) == (op->kind == ACT_WHILE))
          break;
        visit.guard = false;
        visit.id = ++m->report.iterations;
        m->iteration = &visit;
        shell_act_decision_t selected = {.outer = m->decision,
                                         .site = op->site,
                                         .identity = ++m->report.decisions,
                                         .matched = edge.matched,
                                         .parsed = edge.parsed,
                                         .joined = edge.joined,
                                         .producer = edge.forwarded,
                                         .compared = edge.compared,
                                         .status = edge.byte,
                                         .positive = !edge.byte,
                                         .iteration = visit.id};
        m->decision = &selected;
        st = walk(m, op->then_start, op->end, context.tested, iterator, &edge);
        m->decision = selected.outer;
        m->iteration = visit.outer;
        if (st != SHELL_DEP_OK)
          return st;
        if (p->on_branch && edge.reason != ACT_BLOCKED)
          p->on_branch(m->context, &selected, m->report.requests, edge);
        if (p->on_pass && edge.reason != ACT_BLOCKED)
          p->on_pass(m->context, &visit, m->worker, m->report.requests, edge);
        /* A terminating guard is not the status of the loop. */
        joined_token = edge.joined;
        forwarded = edge.forwarded;
        if (loop_done(&edge)) {
          raw = edge.byte;
          break;
        }
        if (edge.reason != ACT_FALLTHROUGH) {
          *out = edge;
          return SHELL_DEP_OK;
        }
        raw = edge.byte;
      }
    } else if (op->kind == ACT_FOR || op->kind == ACT_LIST) {
      if (op->kind == ACT_FOR && !frame && !m->reading)
        return SHELL_DEP_EUNMODELED;
      /* A positional for-list expands before its first iteration.
       * Subsequent set -- writes cannot redirect an existing snapshot. */
      shell_source_span_t snapshot[SHELL_ACT_ARGS];
      act_trace_t origins = {0};
      unsigned offset = 0;
      unsigned count = args.count;
      shell_source_span_t paired[SHELL_ACT_ARGS], array = {0};
      unsigned population = 0;
      unsigned versions[SHELL_ACT_ARGS];
      bool keys = false;
      const act_word_t *head =
          op->kind == ACT_LIST && op->count == 1 ? p->words + op->words : NULL;
      act_word_t selected;
      if (head && head->role == ACT_WINDOW && head->other == ACT_VALUES) {
        shell_dep_error_t err =
            act_number_window(&m->jobs, args, head, &selected);
        if (err)
          return err;
        head = &selected;
      }
      if (head && (head->role == ACT_KEYS || head->role == ACT_VALUES)) {
        act_window_t view;
        shell_dep_error_t st =
            act_array_window(&m->jobs, p->source, *head, &view);
        if (st != SHELL_DEP_OK)
          return st;
        count = view.count;
        population = view.population;
        array = head->bytes;
        keys = head->role == ACT_KEYS;
        for (unsigned k = 0; k < count; ++k) {
          if (!keys) {
            origins.rows[k] = view.cells[k].row;
            origins.matches[k] = view.cells[k].match;
            origins.suppliers[k] = view.cells[k].supplier;
          }
          versions[k] = view.cells[k].version;
          snapshot[k] = keys ? view.cells[k].key : view.cells[k].value;
          paired[k] = keys ? view.cells[k].value : view.cells[k].key;
        }
      } else if (op->kind == ACT_LIST) {
        act_globs_t list;
        shell_dep_error_t st = act_glob_args(
            p->source, &m->jobs, p->words + op->words, op->count, args,
            iterator, p->directory, m->options, frame, &list);
        if (st != SHELL_DEP_OK)
          return st;
        if (list.failed)
          return expansion_failure(m, &list, out);
        count = list.values.count;
        memcpy(snapshot, list.values.fields, count * sizeof *snapshot);
        memcpy(origins.matches, list.matches, sizeof origins.matches);
        memcpy(origins.rows, list.rows, sizeof origins.rows);
        memcpy(origins.suppliers, list.suppliers, sizeof origins.suppliers);
        origins.count = list.used;
        memcpy(origins.events, list.events, list.used * sizeof *list.events);
      } else {
        if (frame) {
          origins = frame->trace;
          if (args.fields != frame->values.fields + frame->offset) {
            memset(origins.matches, 0, sizeof origins.matches);
            memset(origins.rows, 0, sizeof origins.rows);
            memset(origins.suppliers, 0, sizeof origins.suppliers);
          }
          offset = frame->offset;
        }
        if (count)
          memcpy(snapshot, args.fields, count * sizeof *snapshot);
      }
      unsigned owner = ++m->report.loops;
      if (p->on_list) {
        shell_act_iteration_t list = {.site = op->site,
                                      .owner = owner,
                                      .extent = count,
                                      .array = array,
                                      .population = population,
                                      .by_key = keys};
        p->on_list(m->context, p->source, &list, m->report.requests);
      }
      act_completion_t last = current;
      for (unsigned j = 0; j < count; ++j) {
        shell_act_iteration_t visit = {.site = op->site,
                                       .name = op->head,
                                       .item = snapshot[j],
                                       .array = array,
                                       .by_key = keys,
                                       .population = population,
                                       .extent = count,
                                       .outer = m->iteration,
                                       .owner = owner,
                                       .pass = j + 1,
                                       .id = ++m->report.iterations};
        if (array.length) {
          visit.cell_version = versions[j];
          visit.subscript = keys ? snapshot[j] : paired[j];
          visit.element = keys ? paired[j] : snapshot[j];
        }
        if (op->head.length) {
          act_binding_t b = {.name = op->head, .value = snapshot[j]};
          if (offset + j < SHELL_ACT_ARGS) {
            b.supplier = origins.suppliers[offset + j];
            b.match = origins.matches[offset + j];
            b.row = origins.rows[offset + j];
          }
          if (origins.count) {
            act_globs_t item = {0};
            shell_dep_error_t st =
                act_project_globs(&origins, offset + j, 1, 1, &item);
            if (st != SHELL_DEP_OK)
              return st;
            if (item.used)
              b.origin = item.events[0];
          }
          shell_dep_error_t bound = act_store(&m->jobs, p->source, b);
          if (bound != SHELL_DEP_OK)
            return bound;
          binding_event(m, op->head);
        }
        m->iteration = &visit;
        shell_dep_error_t st =
            walk(m, body, op->end, context.tested, snapshot + j, &last);
        m->iteration = visit.outer;
        if (st != SHELL_DEP_OK)
          return st;
        if (p->on_pass && last.reason != ACT_BLOCKED)
          p->on_pass(m->context, &visit, m->worker, m->report.requests, last);
        if (loop_done(&last))
          break;
        if (last.reason != ACT_FALLTHROUGH) {
          *out = last;
          return SHELL_DEP_OK;
        }
      }
      raw = count ? last.byte : 0;
      joined_token = count ? last.joined : 0;
      forwarded = count ? last.forwarded : 0;
    } else if (op->kind == ACT_REPLACE) {
      if (!frame && !(m->child && m->reading && m->temporary &&
                      m->read_depth == m->stack.depth))
        return SHELL_DEP_EUNMODELED;
      act_globs_t replaced;
      shell_dep_error_t st = act_glob_args(
          p->source, &m->jobs, p->words + op->words + 1u, op->count - 1u, args,
          iterator, p->directory, m->options, frame, &replaced);
      if (st != SHELL_DEP_OK)
        return st;
      if (replaced.failed)
        return expansion_failure(m, &replaced, out);
      if (m->reading && replaced.used)
        return SHELL_DEP_EUNMODELED;
      act_values_t values = replaced.values;
      if (m->reading && m->read_depth == m->stack.depth && m->temporary) {
        *m->read_storage = values;
        m->read_args =
            (shell_act_args_t){m->read_storage->fields, values.count};
      } else {
        if (m->reading && m->read_depth == m->stack.depth &&
            !m->inherited_frame)
          return SHELL_DEP_EUNMODELED;
        if (p->on_position && m->call && m->call->shell == m->child &&
            m->call->worker == m->worker) {
          act_position_t event = {.call = m->call,
                                  .site = op->site,
                                  .before = args,
                                  .after = {values.fields, values.count},
                                  .offset = frame->offset,
                                  .replace = true,
                                  .replaced = frame->replaced};
          st = p->on_position(m->context, &event);
          if (st)
            return st;
        }
        frame->replaced = true;
        frame->values = values;
        frame->offset = 0;
        memcpy(frame->trace.matches, replaced.matches,
               sizeof frame->trace.matches);
        memcpy(frame->trace.rows, replaced.rows, sizeof frame->trace.rows);
        memcpy(frame->trace.suppliers, replaced.suppliers,
               sizeof frame->trace.suppliers);
        frame->trace.count = replaced.used;
        memcpy(frame->trace.events, replaced.events,
               replaced.used * sizeof *replaced.events);
      }
      raw = 0;
    } else if (op->kind == ACT_SHIFT || op->kind == ACT_SHIFT_OPTIONS) {
      bool local_args = m->reading && m->read_depth == m->stack.depth;
      if (local_args && !m->temporary && m->inherited_frame)
        local_args = false;
      if (local_args ? !m->temporary : !frame)
        return SHELL_DEP_EUNMODELED;
      unsigned amount = op->value;
      if (op->kind == ACT_SHIFT_OPTIONS) {
        if (!p->parser || m->jobs.scanner.pos.offset != 1u)
          return SHELL_DEP_EUNMODELED;
        amount = m->jobs.scanner.pos.index - 1u;
      } else if (op->count && p->words[op->words].role != ACT_LITERAL) {
        shell_dep_error_t st = control_count(m, op, args, iterator, &amount);
        if (st != SHELL_DEP_OK)
          return st;
      }
      raw = amount > args.count ? 1u : 0u;
      if (p->on_position && m->call && !local_args &&
          m->call->shell == m->child && m->call->worker == m->worker) {
        act_position_t event = {.call = m->call,
                                .site = op->site,
                                .before = args,
                                .after = args,
                                .offset = frame->offset,
                                .amount = amount,
                                .replaced = frame->replaced,
                                .raw = raw};
        if (!raw && amount) {
          event.after.fields += amount;
          event.after.count -= amount;
        }
        shell_dep_error_t observed = p->on_position(m->context, &event);
        if (observed)
          return observed;
      }
      if (p->on_shift && !m->child && !m->worker && !local_args && frame) {
        p->on_shift(m->context, m->call, m->jobs.scanner.event.identity, amount,
                    !raw && !frame->replaced && !frame->offset, op->site,
                    m->report.requests);
      }
      if (!raw) {
        if (local_args) {
          m->read_args.fields += amount;
          m->read_args.count -= amount;
        } else
          frame->offset += amount;
      }
    } else if (op->kind == ACT_PATH || op->kind == ACT_LOCAL_PATH) {
      if (op->kind == ACT_LOCAL_PATH) {
        unsigned d = m->stack.depth;
        if (!d)
          return SHELL_DEP_EUNMODELED;
        if (!m->saved_path[d].declared) {
          m->saved_path[d].declared = true;
          m->saved_path[d].value = m->path;
          m->saved_path[d].known = m->path_set;
        }
      }
      if (!p->search)
        return SHELL_DEP_EUNMODELED;
      act_values_t values;
      shell_dep_error_t st =
          act_expand_bound(&m->jobs, p->source, p->words + op->words, 1, args,
                           iterator, &values);
      if (st != SHELL_DEP_OK)
        return st;
      if (values.count != 1)
        return SHELL_DEP_EUNMODELED;
      m->path = values.fields[0];
      m->path_set = true;
      raw = 0;
    } else if (op->kind == ACT_LOCALE) {
      m->mode = op->value;
      raw = 0;
    } else if (op->kind == ACT_LENGTH && op->prefix.role == ACT_SIZE) {
      const act_array_t *map =
          act_array_get(&m->jobs, p->source, op->prefix.bytes);
      if (!map)
        return SHELL_DEP_EUNMODELED;
      raw = length_compare(map->count, (act_compare_t)op->value, op->count) ? 0
                                                                            : 1;
    } else if (op->kind == ACT_LENGTH && op->prefix.role == ACT_ELEMENT) {
      const act_cell_t *hit;
      shell_dep_error_t st =
          act_element(&m->jobs, p->source, op->prefix, args, &hit);
      if (st != SHELL_DEP_OK)
        return st;
      act_length_t q = {.op = (act_compare_t)op->value, .limit = op->count};
      st = measured(p->source, hit ? hit->value : (shell_source_span_t){0}, &q,
                    m->mode, &raw);
      if (st != SHELL_DEP_OK)
        return st;
    } else if (op->kind == ACT_LENGTH || op->kind == ACT_ARG_LENGTH) {
      act_length_t q = {
          .name = op->head, .op = (act_compare_t)op->value, .limit = op->count};
      shell_dep_error_t st =
          op->kind == ACT_LENGTH
              ? act_length_test(&m->jobs, p->source, &q, m->mode, &raw)
              : measured(p->source,
                         op->definition - 1u < args.count
                             ? args.fields[op->definition - 1u]
                             : (shell_source_span_t){0},
                         &q, m->mode, &raw);
      if (st != SHELL_DEP_OK)
        return st;
    } else if (op->kind == ACT_GLOB_SET || op->kind == ACT_GLOB_CLEAR) {
      if (op->kind == ACT_GLOB_SET)
        m->options |= op->value;
      else
        m->options &= ~(unsigned)op->value;
      if (p->on_options)
        p->on_options(m->context, op->site, m->options, m->report.steps);
      raw = 0;
    } else if (op->kind == ACT_GLOB_TEST) {
      raw = (m->options & op->value) == op->value ? 0u : 1u;
    } else if (op->kind == ACT_CONDITION) {
      bool truth;
      shell_dep_error_t st =
          condition_truth(m, op->definition, current, args, &compared, &truth,
                          previous_end && previous_end == body - 1u);
      if (st)
        return st;
      raw = truth ? 0 : 1;
    } else if (p->parser && op->kind == ACT_TEST && op->count == 2 &&
               p->words[op->words].role == ACT_LITERAL &&
               spelling(p->source, p->words[op->words].bytes, "-v") &&
               p->words[op->words + 1].role == ACT_LITERAL &&
               spelling(p->source, p->words[op->words + 1].bytes, "OPTARG")) {
      const act_binding_t *b =
          act_lookup(&m->jobs, p->source, p->parser->optarg);
      if (!b || b->latent ||
          (b->kind != ACT_BIND_BYTES && b->kind != ACT_BIND_UNSET))
        return SHELL_DEP_EUNMODELED;
      raw = b->kind == ACT_BIND_UNSET;
    } else if (op->kind == ACT_TEST && op->prefix.role == ACT_ELEMENT) {
      const act_cell_t *hit;
      shell_dep_error_t st =
          act_element(&m->jobs, p->source, op->prefix, args, &hit);
      if (st != SHELL_DEP_OK)
        return st;
      raw = hit ? 0 : 1;
    } else if (op->kind == ACT_TEST) {
      shell_dep_error_t st = test_words(
          m, op, args, iterator, current,
          previous_end && previous_end == body - 1u, &compared, &raw);
      if (st != SHELL_DEP_OK)
        return st;
    } else if (op->kind == ACT_LET) {
      for (unsigned k = 0; k < op->count; ++k) {
        if (k && m->report.steps == ACT_STEPS)
          return SHELL_DEP_ETRUNC;
        if (k)
          ++m->report.steps;
        shell_arithmetic_for_result_t value;
        shell_dep_error_t st = number_sequence(
            m, p->words[op->words + k].bytes, SHELL_ARITH_FOR_INITIALIZE,
            (act_number_frame_t){
                .args = args, .byte = current.byte, .mode = m->mode},
            &value);
        if (st)
          return st;
        if (value.empty)
          return SHELL_DEP_EUNMODELED;
        raw = value.value ? 0u : 1u;
      }

    } else if (op->kind == ACT_NUMBER) {
      shell_arithmetic_for_result_t value;
      shell_dep_error_t st = number_sequence(
          m, op->head, SHELL_ARITH_FOR_INITIALIZE,
          (act_number_frame_t){
              .args = args, .byte = current.byte, .mode = m->mode},
          &value);
      if (st)
        return st;
      raw = value.value ? 0u : 1u;
    } else if (op->kind == ACT_ARITY_COMPARE) {
      if (!frame && !m->reading)
        return SHELL_DEP_EUNMODELED;
      raw = length_compare(args.count, (act_compare_t)op->value, op->count)
                ? 0u
                : 1u;
    } else if (op->kind == ACT_ARITY) {
      if (!frame && !m->reading)
        return SHELL_DEP_EUNMODELED;
      raw = args.count ? 0u : 1u;
    } else if (op->kind == ACT_INCLUDE) {
      act_globs_t projection;
      shell_dep_error_t st = act_glob_args(
          p->source, &m->jobs, p->words + op->words, op->count, args, iterator,
          p->directory, m->options, frame, &projection);
      if (st != SHELL_DEP_OK)
        return st;
      act_values_t values = projection.values;
      /* Only plain inherited frames keep their caller's positional metadata.
       * Never reinterpret a new source argument list as that old frame. */
      if (projection.used ||
          (frame && frame->trace.count && (values.count != 1 || m->reading)))
        return SHELL_DEP_EUNMODELED;
      if (!values.count)
        return SHELL_DEP_EUNMODELED;
      unsigned file;
      st = act_read_index(p->source, values.fields[0], p->files, p->file_count,
                          &file);
      if (st != SHELL_DEP_OK)
        return st;
      uint32_t bit = UINT32_C(1) << file;
      if (m->active_files & bit)
        return SHELL_DEP_EUNMODELED;
      m->active_files |= bit;
      unsigned prior = m->reading, depth = m->read_depth;
      shell_act_args_t old = m->read_args;
      act_values_t *prior_storage = m->read_storage;
      m->read_storage = &values;
      bool saved_temp = m->temporary, saved_frame = m->inherited_frame;
      m->inherited_frame = (m->stack.depth || p->positionals) &&
                           (!prior || depth != m->stack.depth);
      m->temporary = values.count > 1;
      if (!(m->report.read_set & bit))
        m->report.first_read[file] = op->site;
      m->report.read_set |= bit;
      ++m->report.reads;
      m->reading = file + 1u;
      m->read_depth = m->stack.depth;
      m->read_args = values.count == 1 ? args
                                       : (shell_act_args_t){values.fields + 1,
                                                            values.count - 1u};
      act_completion_t child = current;
      st = walk(m, p->ranges[file].begin, p->ranges[file].end, context.tested,
                NULL, &child);
      m->active_files &= ~bit;
      m->reading = prior;
      m->read_depth = depth;
      m->read_args = old;
      m->read_storage = prior_storage;
      m->temporary = saved_temp;
      m->inherited_frame = saved_frame;
      if (st != SHELL_DEP_OK)
        return st;
      if (child.reason != ACT_FALLTHROUGH && child.reason != ACT_RETURN) {
        current = child;
        break;
      }
      raw = child.byte;
      joined_token = child.joined;
      forwarded = child.forwarded;
    } else if (op->kind == ACT_CALL) {
      act_globs_t call;
      shell_dep_error_t st =
          act_glob_args(p->source, &m->jobs, p->words + op->words, op->count,
                        args, iterator, p->directory, m->options, frame, &call);
      if (st != SHELL_DEP_OK)
        return st;
      if (call.failed)
        return expansion_failure(m, &call, out);
      shell_act_fds_t caller;
      if (op->actions) {
        caller = m->fds;
        bool ok;
        st = act_setup(p, op, &m->jobs, args, &m->report, &m->fds, m->worker,
                       &ok);
        if (st != SHELL_DEP_OK)
          return st;
        if (!ok) {
          m->fds = caller;
          raw = 1;
          goto complete_command;
        }
      }
      unsigned d = op->definition;
      const shell_act_descent_t *plan = p->descent;
      shell_source_span_t name = p->defs[d].name;
      bool ranked = plan && plan->definition.start == name.start &&
                    plan->definition.length == name.length;
      unsigned rank = 0, minor = 0;
      if (ranked) {
        if (!plan->field || plan->field > call.values.count ||
            !act_array_number(p->source, call.values.fields[plan->field - 1],
                              &rank))
          return SHELL_DEP_EUNMODELED;
        if (plan->minor &&
            (plan->minor > call.values.count ||
             !act_array_number(p->source, call.values.fields[plan->minor - 1],
                               &minor)))
          return SHELL_DEP_EUNMODELED;
        for (const shell_act_call_t *parent = m->call; parent;
             parent = parent->caller)
          if (parent->ranked) {
            if (rank > parent->rank ||
                (rank == parent->rank && minor >= parent->minor_rank))
              return SHELL_DEP_EUNMODELED;
            break;
          }
      }
      st = push_call(&m->stack, d, &call.values, context.tested, ranked);
      if (st != SHELL_DEP_OK)
        return st;
      act_trace_t *trace = &m->stack.frames[m->stack.depth - 1u].trace;
      memcpy(trace->matches, call.matches, sizeof trace->matches);
      memcpy(trace->rows, call.rows, sizeof trace->rows);
      memcpy(trace->suppliers, call.suppliers, sizeof trace->suppliers);
      trace->count = call.used;
      memcpy(trace->events, call.events, call.used * sizeof *call.events);
      if (p->on_call)
        p->on_call(m->context, op->site, p->defs[d].name, m->report.calls);
      ++m->report.calls;
      shell_act_fds_t entry_fds;
      if (p->io)
        entry_fds = m->fds;
      shell_act_call_t active = {
          .mask_known = m->jobs.creation != 0,
          .mask = m->jobs.creation ? m->jobs.creation - 1u : 0,
          .cwd = m->jobs.cwd,
          .fds = p->io ? &entry_fds : NULL,
          .entry = {call.values.fields, call.values.count},
          .ranked = ranked,
          .rank = rank,
          .minor_rank = minor,
          .calling_args = args,
          .incoming = current.byte,
          .incoming_source = current.forwarded,
          .iteration = m->iteration,
          .caller = m->call,
          .site = op->site,
          .name = p->defs[d].name,
          .depth = m->stack.depth,
          .shell = m->child,
          .worker = m->worker,
          .identity = m->report.calls,
          .errexit = p->errexit && !context.tested,
          .tested = context.tested};
      if (p->on_enter) {
        st = p->on_enter(m->context, p->source, &active);
        if (st != SHELL_DEP_OK)
          return st;
      }
      unsigned setup_base = m->report.setup_failures;
      unsigned entry_options = m->options, entry_mode = m->mode;
      option_cursor_t incoming_parser = m->jobs.scanner;
      bool entry_execfail = m->execfail;
      bool entry_pipefail = m->pipefail;
      m->call = &active;
      m->activations[m->stack.depth] = m->report.calls;
      if (m->stack.depth > m->report.peak_depth)
        m->report.peak_depth = m->stack.depth;
      act_completion_t child = current;
      st = walk(m, p->defs[d].begin, p->defs[d].end, context.tested, NULL,
                &child);
      if (op->actions)
        undo_setup(p, op, &caller, &m->fds);
      /* Bash unwinds functions before an ordinary shell exit, but an
       * explicit exit runs EXIT with its active dynamic environment. */
      if (child.reason != ACT_TERMINATE && child.reason != ACT_IMAGE_ERROR)
        act_unbind(&m->jobs, m->stack.depth);
      unsigned level = m->stack.depth;
      if (m->saved_parser[level].pos.index) {
        if ((child.reason != ACT_TERMINATE &&
             child.reason != ACT_IMAGE_ERROR) ||
            m->worker)
          m->jobs.scanner = m->saved_parser[level];
        m->saved_parser[level] = (option_cursor_t){0};
      }
      if (m->local_flags[level]) {
        if ((child.reason != ACT_TERMINATE &&
             child.reason != ACT_IMAGE_ERROR) ||
            m->worker)
          m->options = (m->options & ~(unsigned)SHELL_ACT_OFF) |
                       (m->local_flags[level] & SHELL_ACT_OFF);
        m->pipefail = m->local_pipefail[level];
        m->local_flags[level] = 0;
      }
      if (m->saved_path[level].declared) {
        if ((child.reason != ACT_TERMINATE &&
             child.reason != ACT_IMAGE_ERROR) ||
            m->worker) {
          m->path = m->saved_path[level].value;
          m->path_set = m->saved_path[level].known;
        }
        m->saved_path[level].declared = false;
      }
      if (st == SHELL_DEP_OK && p->on_unwind && child.reason != ACT_BLOCKED) {
        const act_frame_t *done = &m->stack.frames[level - 1u];
        shell_act_args_t remaining = {done->values.fields + done->offset,
                                      done->values.count - done->offset};
        const option_cursor_t *now = &m->jobs.scanner;
        child.cursor_preserved =
            now->pos.index == incoming_parser.pos.index &&
            now->pos.offset == incoming_parser.pos.offset &&
            (now->pos.offset == 1u ||
             (now->owner == incoming_parser.owner &&
              now->cluster.start == incoming_parser.cluster.start &&
              now->cluster.length == incoming_parser.cluster.length));
        st = p->on_unwind(
            m->context, p->source, &active, child, remaining, m->jobs.cwd,
            m->jobs.creation, m->report.setup_failures - setup_base,
            entry_options == m->options && entry_mode == m->mode &&
                entry_pipefail == m->pipefail && entry_execfail == m->execfail);
      }
      if (!m->worker && !m->terminal_args &&
          (child.reason == ACT_ABORT || child.reason == ACT_TERMINATE ||
           child.reason == ACT_IMAGE_ERROR))
        m->terminal_args = m->stack.frames + level - 1;
      m->call = active.caller;
      act_leave(&m->stack);
      if (st != SHELL_DEP_OK)
        return st;
      if (child.reason == ACT_BREAKING || child.reason == ACT_CONTINUING)
        return SHELL_DEP_EUNMODELED;
      if (child.reason == ACT_IMAGE_ERROR || child.reason == ACT_HANDOFF ||
          child.reason == ACT_ABORT || child.reason == ACT_TERMINATE) {
        current = child;
        break;
      }
      raw = child.byte;
      joined_token = child.joined;
      forwarded = child.forwarded;
    } else if (op->kind == ACT_REQUEST || op->kind == ACT_DRAIN) {
      if (op->kind == ACT_DRAIN) {
        if (m->worker || m->stack.depth)
          return SHELL_DEP_EUNMODELED;
        shell_dep_error_t init =
            act_drain_start(&m->jobs, p->coprocess, op->site, 0);
        if (init != SHELL_DEP_OK)
          return init;
        m->worker = m->jobs.pipe.child;
      }
      if (m->report.requests == SHELL_ACT_EVENTS)
        return SHELL_DEP_ETRUNC;
      act_globs_t projected;
      shell_dep_error_t st = act_glob_args(
          p->source, &m->jobs, p->words + op->words, op->count, args, iterator,
          p->directory, m->options, frame, &projected);
      if (st != SHELL_DEP_OK)
        return st;
      if (projected.failed)
        return expansion_failure(m, &projected, out);
      shell_source_span_t image = op->head;
      if (op->expand_image && p->words[op->words - 1u].role == ACT_VECTOR) {
        if (op->count)
          return SHELL_DEP_EUNMODELED;
        st = act_glob_args(p->source, &m->jobs, p->words + op->words - 1u, 1,
                           args, iterator, p->directory, m->options, frame,
                           &projected);
        if (st)
          return st;
        if (!projected.values.count || projected.suppliers[0] ||
            projected.rows[0].identity || projected.matches[0].identity)
          return SHELL_DEP_EUNMODELED;
        image = projected.values.fields[0];
        if (!atom(p->source, image) ||
            (!op->end_options && p->source[image.start] == '-'))
          return SHELL_DEP_EUNMODELED;
        for (unsigned j = 0; j < projected.used; ++j) {
          if (!projected.events[j].first)
            return SHELL_DEP_EUNMODELED;
          --projected.events[j].first;
        }
        unsigned count = --projected.values.count;
        memmove(projected.values.fields, projected.values.fields + 1,
                count * sizeof *projected.values.fields);
        memmove(projected.matches, projected.matches + 1,
                count * sizeof *projected.matches);
        memmove(projected.rows, projected.rows + 1,
                count * sizeof *projected.rows);
        memmove(projected.suppliers, projected.suppliers + 1,
                count * sizeof *projected.suppliers);
      } else if (op->expand_image) {
        act_globs_t head;
        st = act_glob_args(p->source, &m->jobs, p->words + op->words - 1u, 1,
                           args, iterator, p->directory, m->options, frame,
                           &head);
        if (st)
          return st;
        /* No silently discarded pattern, read or capture evidence at the head.
         */
        if (head.values.count != 1 || head.used || head.suppliers[0] ||
            head.rows[0].identity || head.matches[0].identity)
          return SHELL_DEP_EUNMODELED;
        image = head.values.fields[0];
        if (!atom(p->source, image) ||
            (!op->end_options && p->source[image.start] == '-'))
          return SHELL_DEP_EUNMODELED;
      }
      shell_act_fds_t local_fds;
      if (op->actions || op->pipe_both) {
        local_fds = m->fds;
        bool ok;
        st = act_setup(p, op, &m->jobs, args, &m->report, &local_fds, m->worker,
                       &ok);
        if (st != SHELL_DEP_OK)
          return st;
        if (!ok) {
          setup_failed = true;
          raw = 1;
          goto complete_command;
        }
      }
      if (op->handoff && p->image_outcomes) {
        unsigned mode =
            p->image_outcomes(p->source, op->site, image, p->image_context);
        if (!mode || (mode & ~7u))
          return SHELL_DEP_EUNMODELED;
        if (mode & (mode - 1u)) {
          if (!p->choose_image)
            return SHELL_DEP_EUNMODELED;
          unsigned rank = p->choose_image(m->context, active_count(mode));
          while (rank) {
            mode &= mode - 1u;
            --rank;
          }
          mode &= 0u - mode;
        }
        if (mode != SHELL_ACT_REPLACED) {
          if (mode == SHELL_ACT_NOT_FOUND &&
              memchr(p->source + image.start, '/', image.length))
            return SHELL_DEP_EUNMODELED;
          if ((mode != SHELL_ACT_NOT_FOUND && mode != SHELL_ACT_UNUSABLE) ||
              op->override_path || op->environment_name.length)
            return SHELL_DEP_EUNMODELED;
          if (!m->report.image_failures++) {
            m->report.failed_boundary = m->report.requests;
            m->report.failed_image = op->site;
          }
          raw = mode == SHELL_ACT_UNUSABLE ? 126u : 127u;
          if (op->capture.length) {
            /* Only the diagnostic channel is written; capture grammar excludes
             * merging. */
            act_binding_t empty = {.name = op->capture,
                                   .value = {op->capture.start, 0}};
            st = op->declare_capture
                     ? act_declare(&m->jobs, p->source, empty, m->stack.depth)
                     : act_store(&m->jobs, p->source, empty);
            if (!st && op->exporting)
              st = act_export(&m->jobs, p->source, op->capture, true);
            if (st)
              return st;
            if (op->declare_capture || op->exporting)
              raw = 0;
            ++m->report.captures;
            write_event(m, op, op->capture, (shell_source_span_t){0}, 0, 0);
            binding_event(m, op->capture);
            setup_failed = true;
            goto complete_command;
          }
          if (m->execfail && !m->child && !m->stage && !m->worker) {
            setup_failed = true;
            goto complete_command;
          }
          if (!m->worker) {
            m->exit_depth = m->stack.depth;
            m->exit_activation = m->activations[m->exit_depth];
          }
          *out = (act_completion_t){.byte = raw, .reason = ACT_IMAGE_ERROR};
          return SHELL_DEP_OK;
        }
      }
      shell_act_output_t output = {0};
      const shell_act_fds_t *effective =
          op->actions || op->pipe_both ? &local_fds : &m->fds;
      if (m->stage)
        stage_masks(m, effective);
      shell_act_request_t r = {
          .fds = p->io ? effective : NULL,
          .source = p->source,
          .globs = projected.events,
          .glob_count = projected.used,
          .site = op->site,
          .image = op->argv_zero.length ? image : (shell_source_span_t){0},
          .command = op->argv_zero.length ? op->argv_zero : image,
          .matches = projected.matches,
          .rows = projected.rows,
          .suppliers = projected.suppliers,
          .args = {projected.values.fields, projected.values.count},
          .ordinal = m->report.requests,
          .masks_output_status =
              op->capture.length && (op->declare_capture || op->exporting),
          .output = op->capture.length ? &output : NULL,
          .empty_environment = op->empty_environment,
          .handoff = op->handoff,
          .drain = op->kind == ACT_DRAIN,
          .character_mode = m->mode,
          .worker = m->worker,
          .launch = m->worker ? m->jobs.sites[m->worker - 1u]
                              : (shell_source_span_t){0},
          .live = m->jobs.live,
          .activation = m->activations[m->stack.depth],
          .depth = m->stack.depth,
          .tested = context.tested};
      if (op->environment_name.length) {
        unsigned slot = 0;
        while (slot < p->initial_count &&
               !same(p->source, p->initial[slot].name, op->environment_name))
          ++slot;
        if (slot == p->initial_count)
          return SHELL_DEP_EUNMODELED;
        act_values_t local;
        st = act_expand_bound(&m->jobs, p->source, &op->prefix, 1, args,
                              iterator, &local);
        if (st != SHELL_DEP_OK)
          return st;
        if (local.count != 1)
          return SHELL_DEP_EUNMODELED;
        m->prefix_name = op->environment_name;
        m->prefix_value = local.fields[0];
        st = dispatch(m, &r, &raw);
        m->prefix_name = (shell_source_span_t){0};
      } else if (op->override_path) {
        if (!p->search)
          return SHELL_DEP_EUNMODELED;
        act_values_t local;
        st = act_expand_bound(&m->jobs, p->source, &op->prefix, 1, args,
                              iterator, &local);
        if (st != SHELL_DEP_OK)
          return st;
        if (local.count != 1)
          return SHELL_DEP_EUNMODELED;
        shell_source_span_t saved_path = m->path;
        bool saved_set = m->path_set;
        m->path = local.fields[0];
        m->path_set = true;
        st = dispatch(m, &r, &raw);
        m->path = saved_path;
        m->path_set = saved_set;
      } else
        st = dispatch(m, &r, &raw);
      if (st != SHELL_DEP_OK)
        return st;
      if (r.output) {
        if (!output.known)
          return SHELL_DEP_EUNMODELED;
        shell_source_span_t value;
        unsigned lost;
        st = shell_act_capture(p->source, p->bank_size, output.bytes, &value,
                               &lost);
        if (st != SHELL_DEP_OK)
          return st;
        act_binding_t assigned = {.name = op->capture,
                                  .value = value,
                                  .supplier =
                                      (unsigned char)(m->report.requests + 1u)};
        st = op->declare_capture
                 ? act_declare(&m->jobs, p->source, assigned, m->stack.depth)
                 : act_store(&m->jobs, p->source, assigned);
        if (st == SHELL_DEP_OK && op->exporting)
          st = act_export(&m->jobs, p->source, op->capture, true);
        if (op->exporting || op->declare_capture)
          raw = 0;
        if (st != SHELL_DEP_OK)
          return st;
        m->report.capture_handoffs += op->handoff;
        ++m->report.captures;
        m->report.captured_bytes += output.bytes.length;
        m->report.trimmed += lost;
        write_event(m, op, op->capture, (shell_source_span_t){0}, lost, 0);
        binding_event(m, op->capture);
      }
      ++m->report.requests;
      if (op->handoff && !r.output) {
        if (!m->worker && !m->child && !m->stage && p->on_terminal) {
          st = p->on_terminal(m->context, &r);
          if (st)
            return st;
        }
        *out = (act_completion_t){.byte = raw,
                                  .reason = ACT_HANDOFF,
                                  .producer = m->report.requests,
                                  .forwarded = m->report.requests};
        return SHELL_DEP_OK;
      }
      if (op->kind == ACT_DRAIN) {
        m->jobs.pipe.completion = raw;
        m->worker = 0;
        raw = 0;
      }
    } else if (op->kind == ACT_FIXED) {
      if (op->actions || op->pipe_both) {
        shell_act_fds_t local = m->fds;
        bool ok;
        shell_dep_error_t st = act_setup(p, op, &m->jobs, args, &m->report,
                                         &local, m->worker, &ok);
        if (st != SHELL_DEP_OK)
          return st;
        if (!ok) {
          raw = 1;
          goto complete_command;
        }
        if (m->stage)
          stage_masks(m, &local);
      } else if (m->stage)
        stage_masks(m, &m->fds);
      unsigned k = op->value ? 1u : op->head.length == 1 ? 2u : 0u;
      unsigned flag = 1u << k;
      if (!(m->report.fixed_used & flag))
        m->report.fixed_site[k] = op->site;
      m->report.fixed_used |= flag;
    } else
      return SHELL_DEP_EUNMODELED;
    /* A selected arm or iteration already applied errexit at its
     * reached commands. A skipped AND/OR suffix can leave a nonzero
     * status without an exit. Do not retest it at a compound boundary.
     * A function invocation, in contrast, is a new simple command. */
  complete_command:
    if (op->negated)
      raw = raw ? 0u : 1u;
    bool compound = op->kind == ACT_GROUP || op->kind == ACT_CASE ||
                    op->kind == ACT_COUNTED || op->kind == ACT_IF ||
                    op->kind == ACT_FOR || op->kind == ACT_LIST ||
                    op->kind == ACT_WHILE || op->kind == ACT_UNTIL;
    current = act_complete(raw, p->errexit,
                           context.tested || compound || m->stage, false);
    if (!op->negated)
      current.joined = joined_token;
    current.compared = compared;
    if (op->kind == ACT_CONDITION && !setup_failed) {
      const shell_condition_node_t *node = p->predicates + op->definition;
      while (node->operation == SHELL_CONDITION_NOT)
        node = p->predicates + node->left;
      if (node->operation == SHELL_CONDITION_PRIMARY &&
          node->primary.predicate == SHELL_CONDITIONAL_DECIMAL_CAPTURE)
        current.matched = m->jobs.rematch.identity;
    }
    if (op->kind == ACT_OPTIONS && !setup_failed)
      current.parsed = m->report.scans;
    if (op->kind == ACT_REQUEST && !op->negated && !setup_failed &&
        !op->declare_capture && !op->exporting)
      current.producer = m->report.requests;
    if (!op->negated)
      current.forwarded = current.producer ? current.producer : forwarded;
    if (current.reason != ACT_FALLTHROUGH)
      break;
  }
  *out = current;
  return SHELL_DEP_OK;
}
shell_dep_error_t act_analyze(const act_program_t *p, shell_act_model_fn model,
                              void *context, shell_act_report_t *out) {
  shell_act_cursor_t cursor = {0};
  act_machine_t m = {.program = p,
                     .model = model,
                     .context = context,
                     .mode = p->character_mode,
                     .pipefail = p->pipefail,
                     .options = p->options};
  if (p->io) {
    if (p->io->inputs) {
      m.cursor = &cursor;
      const shell_act_inputs_t *inputs = p->io->inputs;
      for (unsigned j = 0; j < inputs->count; j++) {
        const shell_act_feed_t *f = inputs->feeds + j;
        if (f->offset > f->bytes.length || (f->path.length && f->offset) ||
            (!f->path.length && f->fd >= SHELL_ACT_FDS))
          return SHELL_DEP_EUNMODELED;
        if (!f->path.length)
          cursor.offset[f->fd + 1u] = f->offset;
      }
    }
    shell_dep_error_t init =
        act_fd_seed(p->io->read_mask, p->io->write_mask, &m.fds);
    if (init != SHELL_DEP_OK)
      return init;
  }
  m.jobs.numeric_program = p;
  m.jobs.products = p->products;
  if (p->positionals && p->positionals->count) {
    m.root.values.count = p->positionals->count;
    memcpy(m.root.values.fields, p->positionals->fields,
           p->positionals->count * sizeof *p->positionals->fields);
  }
  if (p->location)
    m.jobs.cwd = p->location->cwd;
  m.jobs.creation = p->entry_mask;
  if (p->on_mask) {
    if (!p->entry_mask)
      return SHELL_DEP_EUNMODELED;
    shell_dep_error_t checked =
        p->on_mask(context, p->entry_mask - 1u, (shell_source_span_t){0}, 0);
    if (checked)
      return checked;
  }
  if (p->parser)
    m.jobs.scanner.pos = (shell_act_scan_pos_t){1, 1};
  m.jobs.parser = p->parser;
  m.jobs.initial = p->initial;
  m.jobs.initial_count = p->initial_count;
  for (unsigned i = 0; i < p->initial_count; ++i) {
    const shell_act_initial_t *seed = p->initial + i;
    if (!seed->absent)
      m.jobs.saved[m.jobs.bindings++] = (act_binding_t){
          .name = seed->name, .value = seed->value, .exported = seed->exported};
  }
  act_completion_t result = {0};
  shell_dep_error_t st =
      walk(&m, p->entry, p->file_count ? p->root_end : p->count, false, NULL,
           &result);
  if (st != SHELL_DEP_OK)
    return st;
  if (result.reason == ACT_BREAKING || result.reason == ACT_CONTINUING)
    return SHELL_DEP_EUNMODELED;
  m.report.mask_known = m.jobs.creation != 0;
  if (m.report.mask_known)
    m.report.mask = m.jobs.creation - 1u;
  m.report.cursor = m.jobs.scanner.pos;
  m.report.cwd = m.jobs.cwd;
  m.report.glob_options = m.options;
  m.report.fatal_image = result.reason == ACT_IMAGE_ERROR;
  /* A failed PATH search precedes trap reset. A fatal directory
   * rejection happens after that reset. Returning failures restore traps. */
  if (m.report.fatal_image && result.byte == 126u)
    m.registration.action.kind = ACT_EXIT_DEFAULT;
  m.report.explicit_exit = result.reason == ACT_TERMINATE;
  m.report.launches = m.jobs.issued;
  m.report.pending = m.jobs.live;
  m.report.peak_pending = m.jobs.peak;
  m.report.writers = active_count(m.jobs.pipe.writers);
  if (result.reason == ACT_BLOCKED) {
    m.report.blocked = true;
    *out = m.report;
    return SHELL_DEP_OK;
  }
  if (result.reason == ACT_HANDOFF) {
    m.report.replaced = true;
    m.report.replacement = result.producer;
  }
  if (!m.report.replaced && p->on_terminal) {
    shell_act_request_t snapshot = {
        .source = p->source, .fds = &m.fds, .ordinal = m.report.requests};
    st = p->on_terminal(m.context, &snapshot);
    if (st)
      return st;
  }
  const act_action_t *action = &m.registration.action;
  m.report.action_ignored =
      !m.report.replaced && action->kind == ACT_EXIT_IGNORE;
  if (!m.report.replaced &&
      (action->kind == ACT_EXIT_CAPTURE || action->kind == ACT_EXIT_LOOKUP ||
       action->kind == ACT_EXIT_LIST)) {
    if (m.report.requests == SHELL_ACT_EVENTS || m.report.steps == ACT_STEPS)
      return SHELL_DEP_ETRUNC;
    shell_source_span_t fields[SHELL_ACT_ARGS];
    unsigned char suppliers[SHELL_ACT_ARGS] = {0};
    shell_act_row_ref_t rows[SHELL_ACT_ARGS] = {0};
    shell_act_match_ref_t matches[SHELL_ACT_ARGS] = {0};
    shell_act_exit_field_t evidence[SHELL_ACT_ARGS] = {0};
    shell_act_glob_t origins[SHELL_ACT_ARGS];
    unsigned used = 0;
    unsigned total = 0;
    for (unsigned k = 0; k < m.registration.count; ++k) {
      const act_registration_t *slot = m.registration.slots + k;
      if (slot->window && slot->window->role == ACT_COMPOSED) {
        if (p->uses_read)
          return SHELL_DEP_EUNMODELED;
        if (total == SHELL_ACT_ARGS)
          return SHELL_DEP_ETRUNC;
        const act_frame_t *last = m.terminal_args ? m.terminal_args : &m.root;
        act_subject_t frame = {
            .positional = {last->values.fields + last->offset,
                           last->values.count - last->offset},
            .bindings = &m.jobs,
            .live_status = result.byte,
            .mode = m.mode};
        char text[ACT_CASE_BYTES];
        size_t n;
        st = act_case_render(p, (unsigned)slot->window->index,
                             slot->window->length, &frame, text, &n);
        if (st)
          return st;
        st = exit_intern(p, text, n, fields + total);
        if (st)
          return st;
        evidence[total++] = (shell_act_exit_field_t){
            .phase = SHELL_ACT_EXIT_LATE, .synthetic = true};
        continue;
      }
      if (slot->window && slot->window->role == ACT_RESULT) {
        if (total == SHELL_ACT_ARGS)
          return SHELL_DEP_ETRUNC;
        unsigned j = total++;
        st = exit_number(p, result.byte, fields + j);
        if (st)
          return st;
        evidence[j] =
            (shell_act_exit_field_t){.phase = SHELL_ACT_EXIT_LATE,
                                     .synthetic = true,
                                     .status = true,
                                     .result_source = result.forwarded};
        continue;
      }
      if (slot->window &&
          (slot->window->role == ACT_SIZE || slot->window->role == ACT_COUNT)) {
        if (total == SHELL_ACT_ARGS)
          return SHELL_DEP_ETRUNC;
        unsigned n;
        if (slot->window->role == ACT_SIZE) {
          const act_array_t *map =
              act_array_get(&m.jobs, p->source, slot->window->bytes);
          if (!map)
            return SHELL_DEP_EUNMODELED;
          n = map->count;
        } else {
          if (p->uses_read)
            return SHELL_DEP_EUNMODELED;
          const act_frame_t *last = m.terminal_args ? m.terminal_args : &m.root;
          n = last->values.count - last->offset;
        }
        st = exit_number(p, (unsigned char)n, fields + total);
        if (st)
          return st;
        evidence[total++] = (shell_act_exit_field_t){
            .phase = SHELL_ACT_EXIT_LATE, .synthetic = true};
        continue;
      }
      if (slot->window && (slot->window->role == ACT_KEYS ||
                           slot->window->role == ACT_VALUES)) {
        act_window_t view;
        const act_word_t *w = slot->window;
        st = act_array_window(&m.jobs, p->source, *w, &view);
        if (st)
          return st;
        if (view.count > SHELL_ACT_ARGS - total)
          return SHELL_DEP_ETRUNC;
        for (unsigned i = 0; i < view.count; ++i) {
          const act_cell_t *cell = view.cells + i;
          unsigned j = total++;
          bool keys = w->role == ACT_KEYS;
          fields[j] = keys ? cell->key : cell->value;
          evidence[j] = (shell_act_exit_field_t){.phase = SHELL_ACT_EXIT_LATE,
                                                 .array = w->bytes,
                                                 .key = cell->key,
                                                 .by_key = keys};
          if (!keys) {
            matches[j] = cell->match;
            rows[j] = cell->row;
            suppliers[j] = cell->supplier;
          }
        }
        continue;
      }
      if (slot->window && slot->window->role == ACT_ELEMENT) {
        if (total == SHELL_ACT_ARGS)
          return SHELL_DEP_ETRUNC;
        const act_word_t *w = slot->window;
        const act_cell_t *cell;
        unsigned j = total++;
        const act_frame_t *last = m.terminal_args ? m.terminal_args : &m.root;
        if (w->other == ACT_INDEX && p->uses_read)
          return SHELL_DEP_EUNMODELED;
        shell_act_args_t rest = {last->values.fields + last->offset,
                                 last->values.count - last->offset};
        st = act_project_cell(&m.jobs, p->source, *w, rest, fields + j, &cell);
        if (st)
          return st;
        evidence[j].phase = SHELL_ACT_EXIT_LATE;
        if (cell) {
          matches[j] = cell->match;
          rows[j] = cell->row;
          suppliers[j] = cell->supplier;
          evidence[j].array = w->bytes;
          evidence[j].key = cell->key;
        }
        continue;
      }
      if (slot->window && slot->window->role == ACT_MATCH) {
        act_values_t values;
        const act_word_t *w = slot->window;
        st = act_expand_bound(&m.jobs, p->source, w, 1, (shell_act_args_t){0},
                              NULL, &values);
        if (st)
          return st;
        if (values.count > SHELL_ACT_ARGS - total)
          return SHELL_DEP_ETRUNC;
        for (unsigned i = 0; i < values.count; ++i) {
          unsigned j = total++;
          fields[j] = values.fields[i];
          matches[j] = act_match_ref(&m.jobs, w, i);
          evidence[j].phase = SHELL_ACT_EXIT_LATE;
        }
        continue;
      }
      if (slot->window && slot->window->role == ACT_CHOICE) {
        if (total == SHELL_ACT_ARGS)
          return SHELL_DEP_ETRUNC;
        const act_frame_t *last = m.terminal_args ? m.terminal_args : &m.root;
        if (p->uses_read && (slot->window->index || slot->window->other_index))
          return SHELL_DEP_EUNMODELED;
        act_word_t chosen;
        st = act_choose(&m.jobs, p->source, *slot->window,
                        (shell_act_args_t){last->values.fields + last->offset,
                                           last->values.count - last->offset},
                        &chosen);
        if (st)
          return st;
        unsigned j = total++;
        evidence[j].phase = SHELL_ACT_EXIT_LATE;
        act_registration_t live = {0};
        if (chosen.role == ACT_INDEX) {
          st = exit_positional(last, (unsigned)chosen.index, &live);
          if (st)
            return st;
          fields[j] = live.registered;
          evidence[j].position = live.position;
        } else if (chosen.role == ACT_NAMED) {
          const act_binding_t *b = act_lookup(&m.jobs, p->source, chosen.bytes);
          if (!b || b->kind != ACT_BIND_BYTES)
            return SHELL_DEP_EUNMODELED;
          fields[j] = b->value;
          evidence[j].name = chosen.bytes;
          live.origin = b->origin;
          live.supplier = b->supplier;
          live.match = b->match;
          live.row = b->row;
        } else
          fields[j] = chosen.bytes;
        matches[j] = live.match;
        rows[j] = live.row;
        suppliers[j] = live.supplier;
        if (live.origin.pattern.length) {
          live.origin.first = j;
          live.origin.word = k + 1;
          origins[used++] = live.origin;
        }
        continue;
      }
      if (slot->window) {
        if (p->uses_read)
          return SHELL_DEP_EUNMODELED;
        const act_frame_t *last = m.terminal_args ? m.terminal_args : &m.root;
        shell_act_args_t rest = {last->values.fields + last->offset,
                                 last->values.count - last->offset},
                         view;
        const act_word_t *w = slot->window;
        st = shell_act_slice(rest, w->index, w->limited, w->length, &view);
        if (st)
          return st;
        if (view.count > SHELL_ACT_ARGS - total)
          return SHELL_DEP_ETRUNC;
        for (unsigned i = 0; i < view.count; ++i) {
          unsigned pos = (unsigned)(view.fields - rest.fields) + i + 1;
          act_registration_t live = {0};
          st = exit_positional(last, pos, &live);
          if (st)
            return st;
          unsigned j = total++;
          fields[j] = live.registered;
          evidence[j] = (shell_act_exit_field_t){.phase = SHELL_ACT_EXIT_LATE,
                                                 .position = pos};
          matches[j] = live.match;
          rows[j] = live.row;
          suppliers[j] = live.supplier;
          if (live.origin.pattern.length) {
            live.origin.first = j;
            live.origin.word = k + 1;
            origins[used++] = live.origin;
          }
        }
        continue;
      }
      if (total == SHELL_ACT_ARGS)
        return SHELL_DEP_ETRUNC;
      unsigned j = total++;
      evidence[j] = (shell_act_exit_field_t){
          .phase =
              slot->action.kind == ACT_EXIT_LITERAL   ? SHELL_ACT_EXIT_LITERAL
              : slot->action.kind == ACT_EXIT_CAPTURE ? SHELL_ACT_EXIT_EARLY
                                                      : SHELL_ACT_EXIT_LATE,
          .name = slot->action.kind == ACT_EXIT_LITERAL
                      ? (shell_source_span_t){0}
                      : slot->action.name,
          .registered = slot->registered,
          .known = slot->known};
      evidence[j].position = slot->position;
      if (slot->action.kind == ACT_EXIT_LITERAL) {
        fields[j] = slot->registered;
        continue;
      }
      act_registration_t live = {0};
      if (slot->position && slot->action.kind == ACT_EXIT_LOOKUP) {
        if (p->uses_read)
          return SHELL_DEP_EUNMODELED;
        st = exit_positional(m.terminal_args ? m.terminal_args : &m.root,
                             slot->position, &live);
        if (st)
          return st;
        live.action.kind = ACT_EXIT_CAPTURE;
        slot = &live;
      }
      if (slot->status) {
        evidence[j].synthetic = evidence[j].status = true;
        evidence[j].result_source = slot->source;
      }
      if (slot->action.kind == ACT_EXIT_LOOKUP) {
        const act_binding_t *b =
            act_lookup(&m.jobs, p->source, slot->action.name);
        if (b && b->kind == ACT_BIND_RESULT && !b->result.width) {
          evidence[j].synthetic = evidence[j].status = true;
          evidence[j].result_source = b->result.source;
          st = exit_number(p, b->result.byte, fields + j);
          if (st)
            return st;
          continue;
        }
      }
      st = act_exit_field(&m.jobs, p->source, slot, fields + j);
      if (st)
        return st;
      shell_act_glob_t origin = slot->origin;
      if (slot->action.kind == ACT_EXIT_LOOKUP) {
        const act_binding_t *b =
            act_lookup(&m.jobs, p->source, slot->action.name);
        origin = b->origin;
        matches[j] = b->match;
        rows[j] = b->row;
        suppliers[j] = b->supplier;
      } else {
        matches[j] = slot->match;
        rows[j] = slot->row;
        suppliers[j] = slot->supplier;
      }
      if (origin.pattern.length) {
        origin.first = j;
        origin.word = k + 1;
        origins[used++] = origin;
      }
    }
    const act_registration_t *reg = m.registration.slots;
    shell_act_request_t request = {.source = p->source,
                                   .site = action->site,
                                   .command = action->command,
                                   .args = {fields, total},
                                   .ordinal = m.report.requests,
                                   .character_mode = m.mode,
                                   .live = m.jobs.live,
                                   .exit_action = true,
                                   .depth = m.exit_depth,
                                   .activation = m.exit_activation,
                                   .incoming_exit = result.byte,
                                   .globs = used ? origins : NULL,
                                   .glob_count = used};
    request.matches = matches;
    request.rows = rows;
    request.suppliers = suppliers;
    request.installation = &m.registration.install;
    request.exit_fields = evidence;
    if (m.registration.count && reg->action.name.length) {
      request.captured = reg->action.kind == ACT_EXIT_CAPTURE;
      request.registered_known = reg->known;
      request.action_name = reg->action.name;
      request.registered = reg->registered;
    }
    m.report.before_action = result.byte;
    st = dispatch(&m, &request, &m.report.action_raw);
    if (st != SHELL_DEP_OK)
      return st;
    ++m.report.requests;
    ++m.report.steps;
    m.report.action_ran = true;
    /* On the modeled untested one-command trap, errexit can itself
     * terminate the action. Without it the incoming status survives. */
    if (p->errexit && m.report.action_raw)
      result =
          (act_completion_t){.byte = m.report.action_raw, .reason = ACT_ABORT};
  }
  if (p->on_remaining && p->positionals) {
    shell_act_args_t remaining = {m.root.values.fields + m.root.offset,
                                  m.root.values.count - m.root.offset};
    p->on_remaining(m.context, p->source, remaining, m.report.requests);
  }
  m.report.status = result.byte;
  m.report.aborted = result.reason == ACT_ABORT;
  *out = m.report;
  return SHELL_DEP_OK;
}

static bool same(const char *src, shell_source_span_t a,
                 shell_source_span_t b) {
  return a.length == b.length &&
         !memcmp(src + a.start, src + b.start, a.length);
}
static bool spelling(const char *src, shell_source_span_t a, const char *s) {
  return a.length == strlen(s) && !memcmp(src + a.start, s, a.length);
}
static bool atom(const char *src, shell_source_span_t w) {
  if (!w.length)
    return false;
  for (unsigned i = 0; i < w.length; ++i) {
    unsigned char c = (unsigned char)src[w.start + i];
    if (!shell_ascii_alnum(c) && !shell_ascii_in("_./:+-", c))
      return false;
  }
  return true;
}
static bool slice_decimal(const char *s, unsigned n, unsigned *cursor,
                          unsigned *out) {
  unsigned start = *cursor, value = 0;
  if (start >= n)
    return false;
  while (*cursor < n && shell_ascii_digit((unsigned char)s[*cursor])) {
    if (*cursor - start >= 3u)
      return false;
    value = 10u * value + (unsigned)(s[(*cursor)++] - '0');
  }
  if (*cursor == start || (*cursor > start + 1u && s[start] == '0'))
    return false;
  *out = value;
  return true;
}
static bool vector_slice(const char *s, unsigned n, act_word_t *out) {
  unsigned p = 2, offset, length = 0;
  bool negative = false;
  if (p < n && s[p] == ' ') {
    ++p;
    if (p < n && s[p] == '-') {
      negative = true;
      ++p;
    }
  }
  if (!slice_decimal(s, n, &p, &offset) || !offset)
    return false;
  bool limited = p < n;
  if (limited && (s[p++] != ':' || !slice_decimal(s, n, &p, &length)))
    return false;
  if (p != n)
    return false;
  *out = (act_word_t){.role = ACT_VECTOR,
                      .index = negative ? -(int)offset : (int)offset,
                      .limited = limited,
                      .length = length};
  return true;
}
/* Recognize only a complete quoted slice. In particular :- and
 * :+ are parameter choices, never signed arithmetic offsets. */
bool act_window_word(const char *s, shell_source_span_t word, act_word_t *out) {
  unsigned start = word.start, end = start + word.length;
  if (word.length < 8 || memcmp(s + start, "\"${", 3) ||
      memcmp(s + end - 2, "}\"", 2))
    return false;
  unsigned at = start + 3;
  end -= 2;
  shell_source_span_t array = {0};
  if (!memcmp(s + at, "@:", 2))
    at += 2;
  else {
    unsigned begin = at;
    while (at < end && s[at] != '[')
      ++at;
    array = (shell_source_span_t){begin, at - begin};
    if (end - at <= 4 || memcmp(s + at, "[@]:", 4) || !act_array_name(s, array))
      return false;
    act_word_t simple;
    if (act_array_word(s, word, &simple))
      return false;
    at += 4;
  }
  if (shell_ascii_in("+-?=", s[at]))
    return false;
  unsigned split = at;
  while (split < end && s[split] != ':')
    ++split;
  if (split == at || split + 1 == end)
    return false;
  for (unsigned j = at; j < end; ++j) {
    unsigned char b = (unsigned char)s[j];
    if (!shell_ascii_alnum(b) && !shell_ascii_in("_$#?+*/%()- :\t", b))
      return false;
  }
  act_word_t literal;
  if (!array.length && vector_slice(s + start + 3, end - start - 3, &literal))
    return false;
  *out = (act_word_t){.role = ACT_WINDOW,
                      .other = array.length ? ACT_VALUES : ACT_VECTOR,
                      .bytes = array,
                      .fallback = {at, split - at},
                      .limited = split < end};
  if (split < end)
    out->replacement = (shell_source_span_t){split + 1, end - split - 1};
  return true;
}
static bool computed_member(const char *s, shell_source_span_t w,
                            act_word_t *out) {
  return w.length >= 9 && !memcmp(s + w.start, "\"${", 3) &&
         !memcmp(s + w.start + w.length - 2, "}\"", 2) &&
         act_computed_target(
             s, (shell_source_span_t){w.start + 3, w.length - 5}, out);
}
bool act_operand(const char *s, shell_source_span_t w,
                 shell_source_span_t iterator, act_word_t *out) {
  if (!w.length)
    return false;
  char quote = s[w.start];
  act_word_t result = {.role = ACT_LITERAL, .bytes = w};
  if (quote == '\'' || quote == '"') {
    if (w.length < 2 || s[w.start + w.length - 1u] != quote)
      return false;
    ++w.start;
    w.length -= 2;
    result.bytes = w;
    if (memchr(s + w.start, quote, w.length))
      return false;
    if (quote == '"' && w.length && s[w.start] == '$') {
      ++w.start;
      --w.length;
      bool braced = w.length >= 2 && s[w.start] == '{' &&
                    s[w.start + w.length - 1u] == '}';
      if (braced) {
        ++w.start;
        w.length -= 2;
      }
      if (braced && w.length > 2 && !memcmp(s + w.start, "@:", 2))
        return vector_slice(s + w.start, w.length, out);
      if (identifier(s, w) &&
          shell_builtin_plain_scalar_name(s + w.start, w.length) &&
          !(iterator.length && same(s, w, iterator))) {
        *out = (act_word_t){.role = ACT_NAMED, .bytes = w};
        return true;
      }
      if (spelling(s, w, "@"))
        result = (act_word_t){.role = ACT_VECTOR, .index = 1};
      else if (iterator.length && same(s, w, iterator))
        result = (act_word_t){.role = ACT_ITERATOR};
      else {
        if (!w.length || w.length > (braced ? 2u : 1u) || s[w.start] == '0')
          return false;
        int index = 0;
        for (unsigned j = 0; j < w.length; ++j) {
          unsigned char digit = (unsigned char)s[w.start + j];
          if (!shell_ascii_digit(digit))
            return false;
          index = index * 10 + digit - '0';
        }
        result = (act_word_t){.role = ACT_INDEX, .index = index};
      }
    } else if (quote == '"' && (memchr(s + w.start, '\\', w.length) ||
                                memchr(s + w.start, '$', w.length) ||
                                memchr(s + w.start, 96, w.length)))
      return false;
  } else if (!atom(s, w))
    return false;
  *out = result;
  return true;
}

static unsigned blanks(const char *s, unsigned at, unsigned end) {
  while (at < end && (s[at] == ' ' || s[at] == '\t'))
    ++at;
  return at;
}
static shell_dep_error_t connector(const char *s, unsigned at, unsigned end,
                                   act_request_t *r) {
  at = blanks(s, at, end);
  r->next = ACT_ALWAYS;
  r->background = false;
  if (at < end) {
    if (s[at] == ';' || s[at] == '\n')
      ++at;
    else if (at + 1 < end && (s[at] == '|' || s[at] == '&') &&
             s[at + 1] == s[at]) {
      r->next = s[at] == '|' ? ACT_OR : ACT_AND;
      at += 2;
    } else if (s[at] == '&') {
      r->background = true;
      ++at;
    } else
      return SHELL_DEP_EUNMODELED;
  }
  r->after = blanks(s, at, end);
  if (r->after == end && r->next != ACT_ALWAYS)
    return SHELL_DEP_EUNMODELED;
  return SHELL_DEP_OK;
}
static bool job_ref(const char *s, shell_source_span_t w, bool assignment,
                    shell_source_span_t *out) {
  if (w.length >= 2 && s[w.start] == '"' && s[w.start + w.length - 1] == '"') {
    ++w.start;
    w.length -= 2;
  } else if (!assignment)
    return false;
  if (w.length < 2 || s[w.start] != '$')
    return false;
  ++w.start;
  --w.length;
  if (w.length >= 2 && s[w.start] == '{' && s[w.start + w.length - 1] == '}') {
    ++w.start;
    w.length -= 2;
  }
  if (spelling(s, w, "!")) {
    *out = (shell_source_span_t){0};
    return true;
  }
  if (!identifier(s, w) ||
      !shell_builtin_plain_scalar_name(s + w.start, w.length))
    return false;
  *out = w;
  return true;
}
/* Bare scalar assignment words can contain multibyte text, but no
 * ASCII expansion or list syntax. This permission never applies to
 * a command head or a positional parameter expression. */
static bool multibyte_rhs(const char *s, shell_source_span_t w) {
  bool high = false;
  for (unsigned j = 0; j < w.length; ++j) {
    unsigned char c = (unsigned char)s[w.start + j];
    if (c >= 128)
      high = true;
    else if (!shell_scalar_inert_byte(c))
      return false;
  }
  return high && shell_scalar_valid_literal_utf8(s + w.start, w.length);
}
static bool pipeline_word(const char *s, shell_source_span_t selector,
                          act_op_t *op) {
  shell_source_span_t word = selector;
  if (word.length >= 2 && s[word.start] == '"' &&
      s[word.start + word.length - 1] == '"') {
    ++word.start;
    word.length -= 2;
  }
  const char *bytes = s + word.start;
  if (spelling(s, word, "${#PIPESTATUS[@]}") ||
      spelling(s, word, "${#PIPESTATUS[*]}")) {
    op->stage_count = true;
    op->stage_index = 1;
    return true;
  }
  if (word.length == 17 && !memcmp(bytes, "${PIPESTATUS[-", 14) &&
      !memcmp(bytes + 15, "]}", 2) && bytes[14] >= '1' &&
      bytes[14] <= '0' + SHELL_ACT_STAGES) {
    op->stage_reverse = true;
    op->stage_index = (unsigned)(bytes[14] - '0');
    return true;
  }
  if (word.length == 16 && !memcmp(bytes, "${PIPESTATUS[", 13) &&
      !memcmp(bytes + 14, "]}", 2) && bytes[13] >= '0' &&
      bytes[13] < '0' + SHELL_ACT_STAGES) {
    op->stage_index = 1u + (unsigned)(bytes[13] - '0');
    return true;
  }
  return false;
}
/* Entire arithmetic expansions only. Assignment context needs no
 * splitting premise. Ordinary argv requires double quotes. */
static bool number_word(const char *s, shell_source_span_t word,
                        bool assignment, act_word_t *out) {
  if (word.length >= 2 && s[word.start] == '"' &&
      s[word.start + word.length - 1] == '"') {
    ++word.start;
    word.length -= 2;
  } else if (!assignment)
    return false;
  if (word.length < 5 || memcmp(s + word.start, "$((", 3))
    return false;
  size_t at, n, after;
  unsigned end = word.start + word.length;
  if (!shell_source_arithmetic_content(s, end, word.start, &at, &n, &after) ||
      after != end)
    return false;
  *out = (act_word_t){.role = ACT_CALC, .bytes = {(unsigned)at, (unsigned)n}};
  return true;
}
static bool quoted_member(const char *s, shell_source_span_t word,
                          act_word_t *out) {
  act_op_t op = {0};
  if (!word.length || s[word.start] != '"' || !pipeline_word(s, word, &op))
    return false;
  *out = (act_word_t){.role = ACT_MEMBER,
                      .bytes = word,
                      .index = op.stage_reverse ? -(int)op.stage_index
                                                : (int)op.stage_index,
                      .limited = op.stage_count};
  return true;
}
static shell_dep_error_t
read_request(bool arithmetic, bool arrays, bool results, bool patterns,
             bool choices, act_program_t *plan, const char *s, unsigned start,
             unsigned end, shell_source_span_t iterator, act_request_t *out) {
  act_request_t r = {0};
  bool wait_end = false, forced = false;
  unsigned at = blanks(s, start, end);
  r.site.start = at;
  while (at < end) {
    bool joint = s[at] == '&' && at + 1 < end && s[at + 1] == '>';
    if (!joint && shell_ascii_in(";&|\n", s[at]))
      break;
    if (plan) {
      unsigned pos, dst;
      if (joint || act_fd_prefix(s, at, end, &pos, &dst)) {
        if (plan->redirects == ACT_WORDS)
          return SHELL_DEP_ETRUNC;
        if (!act_fd_parse(s, at, end, &plan->redirect[plan->redirects], &at))
          return SHELL_DEP_EUNMODELED;
        if (plan->redirect[plan->redirects].target.role == ACT_ELEMENT &&
            !arrays)
          return SHELL_DEP_EUNMODELED;
        if (plan->redirect[plan->redirects].target.role == ACT_CHOICE &&
            !choices)
          return SHELL_DEP_EUNMODELED;
        ++plan->redirects;
        r.site.length = at - r.site.start;
        at = blanks(s, at, end);
        continue;
      }
    }
    if (joint)
      return SHELL_DEP_EUNMODELED;
    size_t after;
    if (!shell_source_skip_shell_word(s, end, at, &after) || after <= at ||
        after > end)
      return SHELL_DEP_EUNMODELED;
    shell_source_span_t w = {at, (unsigned)after - at};
    /* Never split an unsupported IO number into an argv field and
     * an implicit stdout or stdin action. */
    if (plan && after < end && (s[after] == '<' || s[after] == '>')) {
      size_t stop;
      uint32_t fd;
      if (shell_source_parse_io_number(s, at, after, &stop, &fd) !=
              SHELL_SOURCE_IO_NUMBER_NONE &&
          stop == after)
        return SHELL_DEP_EUNMODELED;
    }
    if (r.local && r.assign && spelling(s, r.head, "OPTIND")) {
      if (r.count >= SHELL_ACT_ARGS)
        return SHELL_DEP_ETRUNC;
      if (!identifier(s, w) ||
          !shell_builtin_plain_scalar_name(s + w.start, w.length))
        return SHELL_DEP_EUNMODELED;
      r.words[r.count++] = (act_word_t){.bytes = w};
    } else if (!r.count && !r.assign && !r.exporting &&
               spelling(s, r.head, "local") && spelling(s, w, "-")) {
      r.words[r.count++].bytes = w;
    } else if (r.head.length && !r.assign && !r.count &&
               spelling(s, r.head, "local") && spelling(s, w, "-x")) {
      if (r.exporting)
        return SHELL_DEP_EUNMODELED;
      r.exporting = true;
    } else if (r.assign && !r.local && !r.exporting &&
               !spelling(s, r.head, "OPTIND") &&
               !spelling(s, r.head, "LC_ALL")) {
      if (!atom(s, w) ||
          (!spelling(s, w, "exec") &&
           shell_source_word_is_builtin(s + w.start, w.length)) ||
          spelling(s, w, "local"))
        return SHELL_DEP_EUNMODELED;
      r.override_path = spelling(s, r.head, "PATH");
      if (!r.override_path)
        r.environment_name = r.head;
      r.prefix = r.words[0];
      r.head = w;
      r.count = 0;
      r.assign = false;
    } else if (!r.head.length || (!r.count && spelling(s, r.head, "local")) ||
               (!r.count && !r.assign && spelling(s, r.head, "export") &&
                memchr(s + w.start, '=', w.length))) {
      r.local = r.head.length && spelling(s, r.head, "local");
      r.exporting =
          r.exporting || (r.head.length && spelling(s, r.head, "export"));
      const char *eq = memchr(s + w.start, '=', w.length);
      if (eq) {
        unsigned width = (unsigned)(eq - (s + w.start));
        r.head = (shell_source_span_t){w.start, width};
        if (!identifier(s, r.head) ||
            (!shell_builtin_plain_scalar_name(s + w.start, width) &&
             !spelling(s, r.head, "LC_ALL") && !spelling(s, r.head, "PATH") &&
             !spelling(s, r.head, "OPTIND")))
          return SHELL_DEP_EUNMODELED;
        shell_source_span_t rhs = {w.start + width + 1u, w.length - width - 1u},
                            ref;
        act_op_t member = {0};
        if ((arithmetic && number_word(s, rhs, true, r.words)) ||
            act_match_word(s, rhs, false, r.words)) {
          r.assign = true;
        } else if (arrays && act_array_word(s, rhs, r.words)) {
          if (r.words[0].role != ACT_ELEMENT)
            return SHELL_DEP_EUNMODELED;
          r.assign = true;
        } else if (spelling(s, rhs, "$OPTIND") ||
                   spelling(s, rhs, "\"$OPTIND\"") ||
                   spelling(s, rhs, "${OPTIND}")) {
          r.assign = true;
          r.words[0] = (act_word_t){.role = ACT_SCAN_INDEX, .bytes = rhs};
        } else if (results && pipeline_word(s, rhs, &member)) {
          r.assign = true;
          r.words[0] = (act_word_t){.role = ACT_MEMBER,
                                    .bytes = rhs,
                                    .index = member.stage_reverse
                                                 ? -(int)member.stage_index
                                                 : (int)member.stage_index,
                                    .limited = member.stage_count};
        } else if (results &&
                   (spelling(s, rhs, "$?") || spelling(s, rhs, "\"$?\"") ||
                    spelling(s, rhs, "${?}") || spelling(s, rhs, "\"${?}\""))) {
          r.assign = true;
          r.words[0] = (act_word_t){.role = ACT_RESULT, .bytes = rhs};
        } else if (job_ref(s, rhs, true, &ref)) {
          if (!ref.length)
            r.save = true;
          else {
            r.assign = true;
            r.words[0] = (act_word_t){.role = ACT_NAMED, .bytes = ref};
          }
        } else {
          r.assign = true;
          if (!rhs.length || multibyte_rhs(s, rhs))
            r.words[0].bytes = rhs;
          else if ((!act_operand(s, rhs, (shell_source_span_t){0}, r.words) &&
                    !(choices && act_choice_decode(s, rhs, r.words))) ||
                   r.words[0].role == ACT_VECTOR)
            return SHELL_DEP_EUNMODELED;
        }
        r.count = 1;
      } else {
        if (r.local) {
          if (!act_operand(s, w, (shell_source_span_t){0}, r.words))
            return SHELL_DEP_EUNMODELED;
          r.local = false;
          r.count = 1;
          r.site.length = (unsigned)after - r.site.start;
          at = blanks(s, (unsigned)after, end);
          continue;
        }
        if ((!atom(s, w) && !(patterns && spelling(s, w, "["))))
          return SHELL_DEP_EUNMODELED;
        r.head = w;
      }
    } else {
      if (r.count == SHELL_ACT_ARGS)
        return SHELL_DEP_ETRUNC;
      if (r.save || r.assign)
        return SHELL_DEP_EUNMODELED;
      if (spelling(s, r.head, "trap")) {
        /* Keep the exact action-word quotes until both phases have been
         * classified. It is not a normal one-pass operand expansion. */
        r.words[r.count].bytes = w;
      } else if (spelling(s, r.head, "wait")) {
        if (!r.count && !wait_end && r.next_job && spelling(s, w, "-p")) {
          if (r.wait_name.length)
            return SHELL_DEP_EUNMODELED;
          unsigned start = blanks(s, (unsigned)after, end);
          size_t stop;
          if (start == after || start >= end ||
              !shell_source_skip_shell_word(s, end, start, &stop) ||
              stop <= start || stop > end)
            return SHELL_DEP_EUNMODELED;
          r.wait_name = (shell_source_span_t){start, (unsigned)stop - start};
          if (!identifier(s, r.wait_name) ||
              !shell_builtin_plain_scalar_name(s + start, r.wait_name.length) ||
              spelling(s, r.wait_name, "PATH"))
            return SHELL_DEP_EUNMODELED;
          r.site.length = (unsigned)stop - r.site.start;
          at = blanks(s, (unsigned)stop, end);
          continue;
        }
        if (!r.count && !wait_end && spelling(s, w, "-n")) {
          if (r.next_job)
            return SHELL_DEP_EUNMODELED;
          r.next_job = true;
          r.site.length = (unsigned)after - r.site.start;
          at = blanks(s, (unsigned)after, end);
          continue;
        }
        if (!r.count && !wait_end &&
            (spelling(s, w, "--") || spelling(s, w, "-f"))) {
          if (spelling(s, w, "--"))
            wait_end = true;
          else {
            if (forced)
              return SHELL_DEP_EUNMODELED;
            forced = true;
          }
          r.site.length = (unsigned)after - r.site.start;
          at = blanks(s, (unsigned)after, end);
          continue;
        }
        if (!job_ref(s, w, false, &r.words[r.count].bytes))
          return SHELL_DEP_EUNMODELED;
      } else if (results &&
                 (spelling(s, r.head, "return") ||
                  spelling(s, r.head, "exit") || spelling(s, r.head, "test") ||
                  spelling(s, r.head, "[")) &&
                 quoted_member(s, w, &r.words[r.count])) {
        /* index stored on each word, never shared between operands */
      } else if (results &&
                 (spelling(s, r.head, "test") || spelling(s, r.head, "[")) &&
                 (spelling(s, w, "\"$#\"") || spelling(s, w, "\"${#}\""))) {
        r.words[r.count].role = ACT_COUNT;
      } else if (results &&
                 (spelling(s, r.head, "return") ||
                  spelling(s, r.head, "exit") || spelling(s, r.head, "test") ||
                  spelling(s, r.head, "[")) &&
                 (spelling(s, w, "\"$?\"") || spelling(s, w, "\"${?}\""))) {
        r.words[r.count].role = ACT_RESULT;
      } else if ((spelling(s, r.head, "test") || spelling(s, r.head, "[")) &&
                 (spelling(s, w, "=") || spelling(s, w, "!=") ||
                  spelling(s, w, "==") || spelling(s, w, "]") ||
                  spelling(s, w, "!"))) {
        r.words[r.count].bytes = w;
      } else if (spelling(s, r.head, "umask") &&
                 memchr(s + w.start, '=', w.length) && s[w.start] != '\'' &&
                 s[w.start] != '"') {
        /* Only raw permission alphabet: no word splitting or nested expansions.
         */
        for (unsigned j = 0; j < w.length; j++)
          if (!shell_ascii_in("augo=rwxXst,-+", s[w.start + j]))
            return SHELL_DEP_EUNMODELED;
        r.words[r.count].bytes = w;
      } else if (spelling(s, w, "\"$OPTIND\"") ||
                 spelling(s, w, "\"${OPTIND}\"")) {
        r.words[r.count] = (act_word_t){.role = ACT_SCAN_INDEX, .bytes = w};
      } else if (spelling(s, r.head, "shift") &&
                 (spelling(s, w, "\"$((OPTIND-1))\"") ||
                  spelling(s, w, "\"$((OPTIND - 1))\"") ||
                  spelling(s, w, "$((OPTIND-1))"))) {
        r.words[r.count] = (act_word_t){.bytes = w, .limited = true};
      } else if (arrays &&
                 (spelling(s, r.head, "mapfile") ||
                  spelling(s, r.head, "readarray")) &&
                 memchr(s + w.start, ',', w.length)) {
        /* Unquoted comma is inert outside a brace expression. Keep the
         * option payload intact but do not reinterpret a shell expression. */
        bool inert = true;
        for (unsigned j = 0; j < w.length; ++j) {
          unsigned char ch = (unsigned char)s[w.start + j];
          if (!shell_ascii_alnum(ch) && !shell_ascii_in("_./:+-,", ch))
            inert = false;
        }
        if (inert)
          r.words[r.count].bytes = w;
        else if (!act_operand(s, w, iterator, &r.words[r.count]))
          return SHELL_DEP_EUNMODELED;
      } else if (arithmetic &&
                 act_window_word(
                     s, w, &r.words[r.count])) { /* Checked in lowering. */
      } else if (arithmetic &&
                 number_word(s, w, false,
                             &r.words[r.count])) { /* Pure value required by
                                                      field projection. */
      } else if (act_match_word(s, w, true,
                                &r.words[r.count])) { /* Checked in lowering. */
      } else if (arrays &&
                 (act_array_word(s, w, &r.words[r.count]) ||
                  (arithmetic && computed_member(s, w, &r.words[r.count])))) {
        /* Roles checked before lowering. */
      } else if (!act_operand(s, w, iterator, &r.words[r.count]) &&
                 !(choices && act_choice_decode(s, w, &r.words[r.count]))) {
        if (!patterns)
          return SHELL_DEP_EUNMODELED;
        if (memchr(s + w.start, '{', w.length))
          r.words[r.count] = (act_word_t){.role = ACT_PRODUCT, .bytes = w};
        else if (act_pattern_word(s, w))
          r.words[r.count] = (act_word_t){.role = ACT_PATHNAME, .bytes = w};
        else
          return SHELL_DEP_EUNMODELED;
      }
      /* The loop snapshot selects the next assignment, not the value
       * of every later reference after a body write. */
      if (r.words[r.count].role == ACT_ITERATOR)
        r.words[r.count] = (act_word_t){.role = ACT_NAMED, .bytes = iterator};
      ++r.count;
    }
    r.site.length = (unsigned)after - r.site.start;
    at = blanks(s, (unsigned)after, end);
  }
  if (!r.head.length &&
      !(plan && plan->io && plan->io->persist && r.site.length))
    return SHELL_DEP_EUNMODELED;
  if (plan && plan->foreground_pipes &&
      act_pipe_link(s, at, end, &r.merge, &r.after)) {
    r.pipe_next = true;
    *out = r;
    return SHELL_DEP_OK;
  }
  shell_dep_error_t e = connector(s, at, end, &r);
  if (e == SHELL_DEP_OK)
    *out = r;
  return e;
}

shell_dep_error_t act_request(const char *s, unsigned start, unsigned end,
                              shell_source_span_t iterator,
                              act_request_t *out) {
  return read_request(false, false, false, false, false, NULL, s, start, end,
                      iterator, out);
}
static bool identifier(const char *s, shell_source_span_t n) {
  if (!n.length || shell_ascii_digit((unsigned char)s[n.start]))
    return false;
  for (unsigned i = 0; i < n.length; ++i) {
    unsigned char c = (unsigned char)s[n.start + i];
    if (c != '_' && !shell_ascii_alnum(c))
      return false;
  }
  return true;
}
static unsigned newlines(const char *s, unsigned i, unsigned end) {
  i = blanks(s, i, end);
  while (i < end && s[i] == '\n')
    i = blanks(s, i + 1u, end);
  return i;
}
static shell_dep_error_t inventory(bool children, bool braces, const char *s,
                                   size_t length, act_inventory_t *out) {
  if (length > 65536u)
    return SHELL_DEP_ETRUNC;
  act_inventory_t inv = {0};
  bool doc;
  shell_error_t st =
      children
          ? shell_tokenizer_activation_spans(s, length, inv.spans,
                                             SHELL_MAX_GROUPS, &inv.count, &doc)
          : shell_tokenizer_analysis_spans(
                s, length, inv.spans, SHELL_MAX_GROUPS, &inv.count, &doc, true);
  if (st == SHELL_ETRUNC)
    return SHELL_DEP_ETRUNC;
  if (st != SHELL_OK || doc)
    return SHELL_DEP_EUNMODELED;
  unsigned end = (unsigned)length, at = newlines(s, 0, end);
  if (end - at >= 7u && !memcmp(s + at, "set -e;", 7)) {
    inv.errexit = true;
    at = newlines(s, at + 7u, end);
  }
  for (unsigned i = 0; i < inv.count; ++i) {
    const shell_loop_span_t *f = inv.spans + i;
    if (!i && f->kind == SHELL_LOOP_BRACE && end - at >= 6u &&
        !memcmp(s + at, "coproc", 6))
      continue;
    if (f->kind != SHELL_LOOP_FUNCTION) {
      if (f->kind != SHELL_LOOP_FOR_ARITHMETIC && f->kind != SHELL_LOOP_IF &&
          f->kind != SHELL_LOOP_FOR_LIST && f->kind != SHELL_LOOP_WHILE &&
          f->kind != SHELL_LOOP_UNTIL && f->kind != SHELL_LOOP_CASE &&
          f->kind != SHELL_LOOP_CASE_ARM && f->kind != SHELL_LOOP_CHILD &&
          !(braces && f->kind == SHELL_LOOP_BRACE))
        return SHELL_DEP_EUNMODELED;
      continue;
    }
    if (f->start != at || f->name_start != at || f->body_start == 0 ||
        s[f->body_start - 1] != '{' || f->end != f->body_end + 1u ||
        s[f->body_end] != '}')
      return SHELL_DEP_EUNMODELED;
    shell_source_span_t name = {at, (unsigned)f->name_end - at};
    if (!identifier(s, name) ||
        shell_source_word_is_builtin(s + name.start, name.length))
      return SHELL_DEP_EUNMODELED;
    for (unsigned j = 0; j < inv.definitions; ++j) {
      const shell_loop_span_t *other = inv.spans + inv.functions[j];
      if (same(s, name,
               (shell_source_span_t){
                   (unsigned)other->name_start,
                   (unsigned)(other->name_end - other->name_start)}))
        return SHELL_DEP_EUNMODELED;
    }
    if (inv.definitions == SHELL_SAIR_MAX_ACTIVE_FUNCTIONS)
      return SHELL_DEP_ETRUNC;
    inv.functions[inv.definitions++] = i;
    at = blanks(s, (unsigned)f->end, end);
    if (at == end || (s[at] != ';' && s[at] != '\n'))
      return SHELL_DEP_EUNMODELED;
    at = newlines(s, at + 1u, end);
  }
  if (at == end)
    return SHELL_DEP_EUNMODELED;
  inv.root = at;
  *out = inv;
  return SHELL_DEP_OK;
}

shell_dep_error_t act_inventory(const char *s, size_t length,
                                act_inventory_t *out) {
  return inventory(false, false, s, length, out);
}
/* This is a second command language boundary. Refuse shell control
 * words as well as builtins even inside the outer action quotes. */
static bool action_head(const char *s, shell_source_span_t head) {
  static const char *const syntax[] = {
      "if",   "then",  "else",     "elif", "fi",    "case",
      "esac", "while", "until",    "for",  "in",    "select",
      "do",   "done",  "function", "time", "coproc"};
  if (!atom(s, head) || s[head.start] == '-' ||
      shell_ascii_digit((unsigned char)s[head.start]) ||
      shell_source_word_is_builtin(s + head.start, head.length))
    return false;
  for (size_t i = 0; i < sizeof syntax / sizeof syntax[0]; ++i)
    if (spelling(s, head, syntax[i]))
      return false;
  return true;
}
static unsigned exit_position(const char *s, shell_source_span_t ref) {
  if (ref.length < 2 || s[ref.start] != '$')
    return 0;
  unsigned at = 1, end = ref.length, n;
  if (s[ref.start + 1] == '{' && s[ref.start + end - 1] == '}') {
    ++at;
    --end;
  } else if (end != 2)
    return 0;
  return slice_decimal(s + ref.start, end, &at, &n) && at == end ? n : 0;
}
static shell_dep_error_t exit_words(act_program_t *p, shell_source_span_t word,
                                    act_op_t *op, act_action_t *a) {
  const char *s = p->source;
  unsigned at = word.start, end = at + word.length;
  if (word.length < 3 || (s[at] != 39 && s[at] != '"') || s[end - 1] != s[at])
    return SHELL_DEP_EUNMODELED;
  ++at;
  --end;
  if (s[word.start] == 39 && memchr(s + at, 39, end - at))
    return SHELL_DEP_EUNMODELED;
  unsigned start = at;
  while (at < end && s[at] != ' ' && s[at] != '\t')
    ++at;
  a->command = (shell_source_span_t){start, at - start};
  a->kind = ACT_EXIT_LIST;
  act_word_t fields[SHELL_ACT_ARGS];
  op->count = 0;
  while ((at = blanks(s, at, end)) < end) {
    if (op->count == SHELL_ACT_ARGS || p->used == ACT_WORDS)
      return SHELL_DEP_ETRUNC;
    start = at;
    if (s[word.start] == 39) {
      size_t after;
      if (!shell_source_skip_shell_word(s, end, start, &after) ||
          after <= start || after > end ||
          (after < end && s[after] != ' ' && s[after] != '\t'))
        return SHELL_DEP_EUNMODELED;
      at = (unsigned)after;
    } else
      while (at < end && s[at] != ' ' && s[at] != '\t')
        ++at;
    shell_source_span_t part = {start, at - start};
    act_word_t field = {.index = ACT_EXIT_LITERAL, .bytes = part};
    bool protected_arg = s[word.start] == '"' && part.length >= 4 &&
                         s[start] == 39 && s[at - 1] == 39;
    shell_source_span_t ref =
        protected_arg ? (shell_source_span_t){start + 1, part.length - 2}
                      : part;
    act_word_t literal;
    if (s[word.start] == 39 && s[start] == '"' &&
        act_operand(s, part, (shell_source_span_t){0}, &literal) &&
        literal.role == ACT_LITERAL) {
      field.bytes = literal.bytes;
      fields[op->count] = field;
      ++op->count;
      continue;
    }
    act_word_t window;
    if (s[word.start] == 39 &&
        act_operand(s, part, (shell_source_span_t){0}, &window) &&
        window.role == ACT_VECTOR) {
      fields[op->count] = window;
      ++op->count;
      continue;
    }
    if (s[word.start] == 39 && p->indexed_arrays &&
        act_array_word(s, part, &window) &&
        (window.role == ACT_VALUES || window.role == ACT_KEYS ||
         window.role == ACT_ELEMENT || window.role == ACT_SIZE)) {
      fields[op->count] = window;
      ++op->count;
      continue;
    }
    if (s[word.start] == 39 && act_match_word(s, part, true, &window)) {
      p->uses_matches = true;
      fields[op->count] = window;
      ++op->count;
      continue;
    }
    if (s[word.start] == 39 && p->choices &&
        act_choice_decode(s, part, &window)) {
      fields[op->count] = window;
      ++op->count;
      continue;
    }
    if (s[word.start] == 39 &&
        (spelling(s, part, "\"$?\"") || spelling(s, part, "\"${?}\""))) {
      fields[op->count] = (act_word_t){.role = ACT_RESULT};
      ++op->count;
      continue;
    }
    if (s[word.start] == '"' &&
        (spelling(s, ref, "$?") || spelling(s, ref, "${?}"))) {
      fields[op->count] = (act_word_t){.role = ACT_RESULT, .limited = true};
      ++op->count;
      continue;
    }
    if (s[word.start] == 39 &&
        (spelling(s, part, "\"$#\"") || spelling(s, part, "\"${#}\""))) {
      fields[op->count] = (act_word_t){.role = ACT_COUNT};
      ++op->count;
      continue;
    }
    unsigned pos = exit_position(s, ref);
    if (s[word.start] == 39 && part.length >= 4 && s[start] == '"' &&
        s[at - 1] == '"' &&
        (pos = exit_position(
             s, (shell_source_span_t){start + 1, part.length - 2})) != 0) {
      field.index = ACT_EXIT_LOOKUP;
      field.other_index = (int)pos;
      field.bytes = (shell_source_span_t){0};
    } else if (pos && s[word.start] == '"') {
      field.index = ACT_EXIT_CAPTURE;
      field.other_index = (int)pos;
      field.limited = protected_arg;
      field.bytes = (shell_source_span_t){0};
    } else if (s[word.start] == '"' && part.length >= 4 && s[start] == 39 &&
               s[start + 1] == '$' && s[at - 1] == 39) {
      if (!job_ref(s, (shell_source_span_t){start + 1, part.length - 2}, true,
                   &field.bytes) ||
          !field.bytes.length)
        return SHELL_DEP_EUNMODELED;
      field.index = ACT_EXIT_CAPTURE;
      field.limited = true;
    } else if (!atom(s, part)) {
      if (s[word.start] == '"' && part.length >= 7 && s[start] == 92 &&
          s[start + 1] == '"' && s[start + 2] == 92 && s[start + 3] == '$' &&
          s[at - 2] == 92 && s[at - 1] == '"') {
        if (!job_ref(s, (shell_source_span_t){start + 3, part.length - 5}, true,
                     &field.bytes) ||
            !field.bytes.length)
          return SHELL_DEP_EUNMODELED;
        field.index = ACT_EXIT_LOOKUP;
      } else if (s[word.start] == 39 && s[part.start] == '"') {
        if (job_ref(s, part, false, &field.bytes) && field.bytes.length)
          field.index = ACT_EXIT_LOOKUP;
        else {
          act_op_t expr = {0};
          shell_dep_error_t st = act_case_parts(p, part, true, &expr);
          if (st)
            return st;
          field = (act_word_t){.role = ACT_COMPOSED,
                               .index = (int)expr.words,
                               .length = expr.count};
        }
      } else {
        if (s[word.start] != '"' || s[part.start] != '$' ||
            !job_ref(s, part, true, &field.bytes) || !field.bytes.length)
          return SHELL_DEP_EUNMODELED;
        field.index = ACT_EXIT_CAPTURE;
      }
    }
    fields[op->count] = field;
    ++op->count;
  }
  if (op->count > ACT_WORDS - p->used)
    return SHELL_DEP_ETRUNC;
  op->words = p->used;
  memcpy(p->words + p->used, fields, sizeof *fields * op->count);
  p->used += op->count;
  return SHELL_DEP_OK;
}
static shell_dep_error_t emit_request(act_program_t *p, const act_request_t *r,
                                      act_link_t incoming, bool function) {
  if (p->count == ACT_OPS || r->count > ACT_WORDS - p->used)
    return SHELL_DEP_ETRUNC;
  act_op_t op = {.kind = ACT_REQUEST,
                 .site = r->site,
                 .head = r->head,
                 .incoming = incoming,
                 .words = p->used,
                 .count = r->count};
  for (unsigned d = 0; d < p->definitions; ++d)
    if (same(p->source, r->head, p->defs[d].name)) {
      op.kind = ACT_CALL;
      op.definition = d;
      break;
    }
  if (r->override_path || r->environment_name.length) {
    if (op.kind != ACT_REQUEST || r->prefix.role == ACT_CALC ||
        r->prefix.role == ACT_RESULT || r->prefix.role == ACT_MEMBER ||
        r->prefix.role == ACT_VECTOR ||
        (!function && !p->positionals && r->prefix.role != ACT_LITERAL &&
         r->prefix.role != ACT_NAMED && r->prefix.role != ACT_CHOICE &&
         r->prefix.role != ACT_ELEMENT))
      return SHELL_DEP_EUNMODELED;
    op.override_path = r->override_path;
    op.environment_name = r->environment_name;
    op.prefix = r->prefix;
  }
  if (r->exporting && (r->assign || !p->scalar_output ||
                       !spelling(p->source, r->head, "local"))) {
    if (!r->assign || r->save || spelling(p->source, r->head, "PATH") ||
        spelling(p->source, r->head, "LC_ALL"))
      return SHELL_DEP_EUNMODELED;
    op.exporting = true;
  }
  if (r->local && (!function || !r->assign))
    return SHELL_DEP_EUNMODELED;
  if (r->assign)
    op.kind = r->local ? ACT_LOCAL : ACT_ASSIGN;
  if ((r->assign || r->save) && spelling(p->source, r->head, "OPTIND")) {
    if (r->save || r->exporting || (!r->local && r->count != 1))
      return SHELL_DEP_EUNMODELED;
    if (r->words[0].role == ACT_LITERAL) {
      if (!r->words[0].bytes.length)
        return SHELL_DEP_EUNMODELED;
      shell_source_span_t input = r->words[0].bytes;
      unsigned cursor = 0, value;
      if (p->source[input.start] == '0' ||
          !slice_decimal(p->source + input.start, input.length, &cursor,
                         &value) ||
          cursor != input.length || !value || value > SHELL_ACT_ARGS + 1u)
        return SHELL_DEP_EUNMODELED;
      op.definition = value;
    } else if (r->local ||
               (r->words[0].role != ACT_NAMED && r->words[0].role != ACT_INDEX))
      return SHELL_DEP_EUNMODELED;
    op.kind = ACT_RESET_PARSER;
    op.value = r->local;
    p->uses_parser = true;
  }
  if ((r->assign || r->save) && spelling(p->source, r->head, "PATH")) {
    if (r->save)
      return SHELL_DEP_EUNMODELED;
    op.kind = r->local ? ACT_LOCAL_PATH : ACT_PATH;
  }
  if ((r->assign || r->save) && spelling(p->source, r->head, "LC_ALL")) {
    if (r->local || r->save || r->words[0].role != ACT_LITERAL)
      return SHELL_DEP_EUNMODELED;
    shell_source_span_t value = r->words[0].bytes;
    if (spelling(p->source, value, "C") || spelling(p->source, value, "POSIX"))
      op.value = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
    else if (spelling(p->source, value, "C.UTF-8"))
      op.value = SHELL_DEP_ENTRY_CHARACTERS_UTF8;
    else
      return SHELL_DEP_EUNMODELED;
    op.kind = ACT_LOCALE;
    p->uses_locale = true;
  }
  if (r->save) {
    if (function)
      return SHELL_DEP_EUNMODELED;
    op.kind = ACT_SAVE_JOB;
    p->uses_jobs = true;
  }
  if (op.kind == ACT_REQUEST) {
    const char *s = p->source;
    if (r->capture.length && spelling(s, r->head, "umask")) {
      op.kind = ACT_MASK_CAPTURE;
      p->uses_mask = true;
      op.capture = r->capture;
    } else if (r->capture.length && spelling(s, r->head, "pwd") && !r->count) {
      op.kind = ACT_CAPTURE_PWD;
      op.capture = r->capture;
    } else if (r->capture.length) {
      if (!spelling(s, r->head, "printf") || !r->count)
        return SHELL_DEP_EUNMODELED;
      op.kind = ACT_CAPTURE_PRINT;
      op.capture = r->capture;
    } else if (spelling(s, r->head, "mapfile") ||
               spelling(s, r->head, "readarray")) {
      if (!p->indexed_arrays || !p->io || !p->io->inputs ||
          !p->io->inputs->array_indices.length || op.override_path ||
          op.environment_name.length || r->background)
        return SHELL_DEP_EUNMODELED;
      op.kind = ACT_BATCH;
    } else if (p->scalar_output && spelling(s, r->head, "printf") &&
               r->count >= 3 && r->words->role == ACT_LITERAL &&
               spelling(s, r->words[0].bytes, "-v")) {
      op.kind = ACT_PRINT_SET;
    } else if (p->io && p->io->print_stream && spelling(s, r->head, "printf")) {
      if (op.override_path || op.environment_name.length)
        return SHELL_DEP_EUNMODELED;
      op.kind = ACT_PRINT_STREAM;
    } else if (p->scalar_output && function && spelling(s, r->head, "local") &&
               r->count &&
               (r->words->role != ACT_LITERAL ||
                !spelling(s, r->words->bytes, "-"))) {
      op.exporting = r->exporting;
      op.kind = ACT_SHADOW;
      if (r->words->role == ACT_LITERAL && spelling(s, r->words->bytes, "-I"))
        op.value = 1;
    } else if (spelling(s, r->head, "[")) {
      if (!p->extended_loops || !r->count ||
          r->words[r->count - 1].role != ACT_LITERAL ||
          !spelling(s, r->words[r->count - 1].bytes, "]"))
        return SHELL_DEP_EUNMODELED;
      op.kind = ACT_TEST;
      --op.count;
    } else if (p->extended_loops && spelling(s, r->head, "test")) {
      op.kind = ACT_TEST;
    } else if (spelling(s, r->head, "break") ||
               spelling(s, r->head, "continue")) {
      if (!p->extended_loops || !p->lexical_loops || r->count > 1)
        return SHELL_DEP_EUNMODELED;
      op.kind = spelling(s, r->head, "break") ? ACT_BREAK : ACT_CONTINUE;
      op.value = 1;
      if (r->count &&
          (r->words->role == ACT_CALC || r->words->role == ACT_INDEX ||
           r->words->role == ACT_NAMED ||
           (r->words->role == ACT_CHOICE || r->words->role == ACT_ELEMENT)))
        op.value = (unsigned char)p->lexical_loops;
      else if (r->count) {
        const act_word_t *word = r->words;
        unsigned level, cursor = 0;
        if (word->role != ACT_LITERAL ||
            !slice_decimal(s + word->bytes.start, word->bytes.length, &cursor,
                           &level) ||
            cursor != word->bytes.length || !level)
          return SHELL_DEP_EUNMODELED;
        op.value = (unsigned char)(level > p->lexical_loops ? p->lexical_loops
                                                            : level);
      }
    } else if (spelling(s, r->head, "local")) {
      if (!function || r->count != 1 || !spelling(s, r->words[0].bytes, "-"))
        return SHELL_DEP_EUNMODELED;
      op.kind = ACT_LOCAL_FLAGS;
      if (!p->foreground_pipes)
        p->uses_patterns = true;
    } else if (spelling(s, r->head, "unset")) {
      if (r->count != 2 || r->words[0].role != ACT_LITERAL ||
          !spelling(s, r->words[0].bytes, "-v") ||
          r->words[1].role != ACT_LITERAL)
        return SHELL_DEP_EUNMODELED;
      shell_source_span_t n = r->words[1].bytes;
      if (p->indexed_arrays && n.start &&
          (s[n.start - 1] == '\'' || s[n.start - 1] == '"') &&
          (act_array_target(s, n, &op.prefix) ||
           (p->numbers && act_computed_target(s, n, &op.prefix)))) {
        op.kind = ACT_ARRAY_ERASE;
        op.head = op.prefix.bytes;
      } else {
        if (!identifier(s, n) ||
            !shell_builtin_plain_scalar_name(s + n.start, n.length) ||
            spelling(s, n, "PATH") || spelling(s, n, "LC_ALL"))
          return SHELL_DEP_EUNMODELED;
        op.head = n;
        op.kind = ACT_UNSET;
      }
    } else if (spelling(s, r->head, "export")) {
      unsigned first = 0;
      op.value = 1;
      if (r->count && r->words[0].role == ACT_LITERAL &&
          spelling(s, r->words[0].bytes, "-n")) {
        first = 1;
        op.value = 0;
      }
      if (first < r->count && r->words[first].role == ACT_LITERAL &&
          spelling(s, r->words[first].bytes, "--"))
        ++first;
      if (first == r->count)
        return SHELL_DEP_EUNMODELED;
      for (unsigned k = first; k < r->count; ++k) {
        shell_source_span_t n = r->words[k].bytes;
        if (r->words[k].role != ACT_LITERAL || !identifier(s, n) ||
            !shell_builtin_plain_scalar_name(s + n.start, n.length) ||
            spelling(s, n, "PATH") || spelling(s, n, "LC_ALL"))
          return SHELL_DEP_EUNMODELED;
      }
      op.kind = ACT_ATTRIBUTE;
      op.words += first;
      op.count -= first;
    } else if (p->io && p->io->persist && spelling(s, r->head, "exec") &&
               !r->count) {
      if (r->override_path || r->environment_name.length)
        return SHELL_DEP_EUNMODELED;
      op.kind = ACT_PERSIST;
    } else if (spelling(s, r->head, "exec")) {
      if (!p->handoffs || r->capture.length || !r->count)
        return SHELL_DEP_EUNMODELED;
      unsigned first = 0;
      if (r->words[0].role == ACT_LITERAL &&
          spelling(s, r->words[0].bytes, "-c")) {
        op.empty_environment = true;
        ++first;
      }
      if (first < r->count && r->words[first].role == ACT_LITERAL &&
          spelling(s, r->words[first].bytes, "-a")) {
        if (++first == r->count || r->words[first].role != ACT_LITERAL ||
            !atom(s, r->words[first].bytes))
          return SHELL_DEP_EUNMODELED;
        op.argv_zero = r->words[first++].bytes;
      }
      bool marker = first < r->count && r->words[first].role == ACT_LITERAL &&
                    spelling(s, r->words[first].bytes, "--");
      if (marker)
        ++first;
      if (first == r->count)
        return SHELL_DEP_EUNMODELED;
      const act_word_t *image = r->words + first;
      op.expand_image = image->role != ACT_LITERAL;
      op.end_options = marker;
      if (op.expand_image && image->role != ACT_VECTOR &&
          image->role != ACT_INDEX && image->role != ACT_NAMED &&
          image->role != ACT_CHOICE && image->role != ACT_ELEMENT)
        return SHELL_DEP_EUNMODELED;
      shell_source_span_t target = image->bytes;
      if (!op.expand_image &&
          (!atom(s, target) || (!marker && s[target.start] == '-')))
        return SHELL_DEP_EUNMODELED;
      op.handoff = true;
      op.head = target;
      op.words += first + 1u;
      op.count -= first + 1u;
    } else if (p->io && p->io->print_stream && spelling(s, r->head, "pwd") &&
               !r->count) {
      op.kind = ACT_PWD;
    } else if (spelling(s, r->head, "getopts")) {
      unsigned first = r->count && r->words[0].role == ACT_LITERAL &&
                               spelling(s, r->words[0].bytes, "--")
                           ? 1u
                           : 0u;
      if (r->count < first + 2u || op.override_path ||
          op.environment_name.length ||
          r->words[first + 1u].role == ACT_PRODUCT ||
          r->words[first].role == ACT_PRODUCT ||
          r->words[first + 1u].role == ACT_VALUES ||
          r->words[first + 1u].role == ACT_KEYS ||
          r->words[first].role == ACT_VALUES ||
          r->words[first].role == ACT_KEYS ||
          r->words[first + 1u].role == ACT_VECTOR ||
          r->words[first].role == ACT_VECTOR)
        return SHELL_DEP_EUNMODELED;
      op.words += first;
      op.count -= first;
      op.kind = ACT_OPTIONS;
      p->uses_parser = true;
    } else if (spelling(s, r->head, "umask")) {
      if (op.override_path || op.environment_name.length)
        return SHELL_DEP_EUNMODELED;
      op.kind = ACT_MASK;
      p->uses_mask = true;
    } else if (spelling(s, r->head, "cd")) {
      if (!r->count || op.override_path || op.environment_name.length)
        return SHELL_DEP_EUNMODELED;
      op.kind = ACT_CD;
      p->uses_cd = true;
    } else if (spelling(s, r->head, "command")) {
      unsigned first = 0;
      if (r->count && r->words[0].role == ACT_LITERAL &&
          spelling(s, r->words[0].bytes, "--"))
        ++first;
      if (first == r->count || r->words[first].role != ACT_LITERAL)
        return SHELL_DEP_EUNMODELED;
      shell_source_span_t name = r->words[first].bytes;
      if (!atom(s, name) || s[name.start] == '-' ||
          shell_source_word_is_builtin(s + name.start, name.length))
        return SHELL_DEP_EUNMODELED;
      op.head = name;
      op.words += first + 1u;
      op.count -= first + 1u;
    } else if (spelling(s, r->head, "source") || spelling(s, r->head, ".")) {
      if (!r->count)
        return SHELL_DEP_EUNMODELED;
      op.kind = ACT_INCLUDE;
      p->uses_read = true;
    } else if (spelling(s, r->head, "trap")) {
      unsigned base =
          r->count && spelling(s, r->words[0].bytes, "--") ? 1u : 0u;
      if (r->count != base + 2 || r->background || op.override_path ||
          op.environment_name.length ||
          (!spelling(s, r->words[base + 1].bytes, "EXIT") &&
           !spelling(s, r->words[base + 1].bytes, "0")))
        return SHELL_DEP_EUNMODELED;
      act_action_t action = {0};
      shell_source_span_t word = r->words[base].bytes;
      if (spelling(s, word, "-"))
        action.kind = ACT_EXIT_DEFAULT;
      else if (spelling(s, word, "''") || spelling(s, word, "\"\""))
        action.kind = ACT_EXIT_IGNORE;
      else if (!act_action_decode(s, word, &action)) {
        shell_dep_error_t err = exit_words(p, word, &op, &action);
        if (err)
          return err;
      }
      if (action.command.length && !action_head(s, action.command))
        return SHELL_DEP_EUNMODELED;
      for (unsigned d = 0; d < p->definitions; ++d)
        if (same(s, action.command, p->defs[d].name))
          return SHELL_DEP_EUNMODELED;
      op.kind = ACT_TRAP;
      op.head = action.command;
      op.value = (unsigned char)action.kind;
      if (action.kind != ACT_EXIT_LIST) {
        op.count = 1;
        p->words[p->used++] =
            (act_word_t){.role = ACT_NAMED, .bytes = action.name};
      }
      p->ops[p->count++] = op;
      p->uses_exit = true;
      return SHELL_DEP_OK;
    } else if (p->foreground_pipes && spelling(s, r->head, "shopt") &&
               r->count == 2 && r->words[0].role == ACT_LITERAL &&
               r->words[1].role == ACT_LITERAL &&
               spelling(s, r->words[0].bytes, "-qo") &&
               spelling(s, r->words[1].bytes, "pipefail")) {
      op.kind = ACT_PIPE_QUERY;
    } else if (p->foreground_pipes && spelling(s, r->head, "set") &&
               r->count == 2 && r->words[0].role == ACT_LITERAL &&
               r->words[1].role == ACT_LITERAL &&
               spelling(s, r->words[1].bytes, "pipefail")) {
      if (spelling(s, r->words[0].bytes, "-o"))
        op.value = 1;
      else if (!spelling(s, r->words[0].bytes, "+o"))
        return SHELL_DEP_EUNMODELED;
      op.kind = ACT_PIPE_OPTION;
    } else if (r->count == 2 && r->words[0].role == ACT_LITERAL &&
               r->words[1].role == ACT_LITERAL &&
               spelling(s, r->words[1].bytes, "noglob") &&
               (spelling(s, r->head, "set") || spelling(s, r->head, "shopt"))) {
      shell_source_span_t flag = r->words[0].bytes;
      if (spelling(s, r->head, "shopt")) {
        if (!spelling(s, flag, "-qo"))
          return SHELL_DEP_EUNMODELED;
        op.kind = ACT_GLOB_TEST;
      } else if (spelling(s, flag, "-o"))
        op.kind = ACT_GLOB_SET;
      else if (spelling(s, flag, "+o"))
        op.kind = ACT_GLOB_CLEAR;
      else
        return SHELL_DEP_EUNMODELED;
      op.value = SHELL_ACT_OFF;
      p->uses_patterns = true;
    } else if (p->handoffs && spelling(s, r->head, "shopt") && r->count == 2 &&
               r->words[0].role == ACT_LITERAL &&
               r->words[1].role == ACT_LITERAL &&
               spelling(s, r->words[1].bytes, "execfail")) {
      op.kind = ACT_EXEC_OPTION;
      shell_source_span_t flag = r->words[0].bytes;
      if (spelling(s, flag, "-s"))
        op.value = 1;
      else if (spelling(s, flag, "-q"))
        op.value = 2;
      else if (!spelling(s, flag, "-u"))
        return SHELL_DEP_EUNMODELED;
    } else if (spelling(s, r->head, "shopt")) {
      if (r->count < 2 || r->words[0].role != ACT_LITERAL)
        return SHELL_DEP_EUNMODELED;
      shell_source_span_t action = r->words[0].bytes;
      if (spelling(s, action, "-s"))
        op.kind = ACT_GLOB_SET;
      else if (spelling(s, action, "-q"))
        op.kind = ACT_GLOB_TEST;
      else if (spelling(s, action, "-u"))
        op.kind = ACT_GLOB_CLEAR;
      else
        return SHELL_DEP_EUNMODELED;
      for (unsigned j = 1; j < r->count; ++j) {
        const act_word_t *w = r->words + j;
        if (w->role != ACT_LITERAL)
          return SHELL_DEP_EUNMODELED;
        if (spelling(s, w->bytes, "nullglob"))
          op.value |= SHELL_ACT_NULL;
        else if (spelling(s, w->bytes, "failglob"))
          op.value |= SHELL_ACT_FAIL;
        else if (spelling(s, w->bytes, "dotglob"))
          op.value |= SHELL_ACT_DOT;
        else
          return SHELL_DEP_EUNMODELED;
      }
      p->uses_patterns = true;
    } else if (spelling(s, r->head, "set") && r->count == 1 &&
               r->words[0].role == ACT_LITERAL &&
               (spelling(s, r->words[0].bytes, "-f") ||
                spelling(s, r->words[0].bytes, "+f"))) {
      op.kind =
          spelling(s, r->words[0].bytes, "-f") ? ACT_GLOB_SET : ACT_GLOB_CLEAR;
      op.value = SHELL_ACT_OFF;
      p->uses_patterns = true;
    } else if (spelling(s, r->head, "set")) {
      if ((!function && !p->positionals) || !r->count ||
          r->words[0].role != ACT_LITERAL ||
          !spelling(s, r->words[0].bytes, "--"))
        return SHELL_DEP_EUNMODELED;
      op.kind = ACT_REPLACE;
    } else if (spelling(s, r->head, "shift") && r->count == 1 &&
               r->words[0].role == ACT_LITERAL && r->words[0].limited) {
      if (!function && !p->positionals)
        return SHELL_DEP_EUNMODELED;
      op.kind = ACT_SHIFT_OPTIONS;
      p->uses_parser = true;
    } else if (spelling(s, r->head, "shift")) {
      if ((!function && !p->positionals) || r->count > 1)
        return SHELL_DEP_EUNMODELED;
      unsigned value = 1, cursor = 0;
      if (r->count &&
          !(p->extended_loops &&
            (r->words->role == ACT_CALC || r->words->role == ACT_INDEX ||
             r->words->role == ACT_NAMED ||
             (r->words->role == ACT_CHOICE ||
              r->words->role == ACT_ELEMENT)))) {
        const act_word_t *arg = r->words;
        if (arg->role != ACT_LITERAL ||
            !slice_decimal(s + arg->bytes.start, arg->bytes.length, &cursor,
                           &value) ||
            cursor != arg->bytes.length || value > 255u)
          return SHELL_DEP_EUNMODELED;
      }
      op.kind = ACT_SHIFT;
      op.value = (unsigned char)value;
    } else if (spelling(s, r->head, "wait")) {
      if (function)
        p->uses_next = true;
      if (r->next_job) {
        op.wait_name = r->wait_name;
        op.next_job = true;
        p->uses_next = true;
      }
      op.kind = ACT_WAIT;
      p->uses_jobs = true;
    } else if (spelling(s, r->head, "exit") || spelling(s, r->head, "return")) {
      bool terminate = spelling(s, r->head, "exit");
      if ((!terminate && !function) || r->count > 1)
        return SHELL_DEP_EUNMODELED;
      op.kind = terminate ? ACT_TERMINATE_LAST : ACT_RETURN_LAST;
      if (p->extended_loops && r->count && r->words[0].role != ACT_VECTOR)
        op.kind = terminate ? ACT_TERMINATE_VALUE : ACT_RETURN_VALUE;
      else if (r->count) {
        const act_word_t *w = r->words;
        unsigned cursor = 0, value;
        if (w->role != ACT_LITERAL ||
            !slice_decimal(s + w->bytes.start, w->bytes.length, &cursor,
                           &value) ||
            cursor != w->bytes.length || value > 255u)
          return SHELL_DEP_EUNMODELED;
        op.kind = terminate ? ACT_TERMINATE_BYTE : ACT_RETURN_BYTE;
        op.value = (unsigned char)value;
      }
    } else if (p->numbers && spelling(s, r->head, "let")) {
      unsigned first = r->count && r->words[0].role == ACT_LITERAL &&
                               spelling(s, r->words[0].bytes, "--")
                           ? 1
                           : 0;
      if (first == r->count || r->background || r->environment_name.length ||
          r->override_path)
        return SHELL_DEP_EUNMODELED;
      for (unsigned j = first; j < r->count; ++j) {
        const act_word_t *w = r->words + j;
        if (w->role != ACT_LITERAL || !w->bytes.length ||
            memchr(s + w->bytes.start, '$', w->bytes.length) ||
            (!first && !j && s[w->bytes.start] == '-'))
          return SHELL_DEP_EUNMODELED;
      }
      op.kind = ACT_LET;
      op.words += first;
      op.count -= first;
    } else if (spelling(s, r->head, "true") || spelling(s, r->head, "false") ||
               spelling(s, r->head, ":")) {
      if (r->count)
        return SHELL_DEP_EUNMODELED;
      op.kind = ACT_FIXED;
      op.value = spelling(s, r->head, "false") ? 1u : 0u;
    } else if (shell_source_word_is_builtin(s + r->head.start,
                                            r->head.length) ||
               spelling(s, r->head, "time") || spelling(s, r->head, "coproc"))
      return SHELL_DEP_EUNMODELED;
  }
  for (unsigned i = 0; i < r->count; ++i) {
    if (i == 0 && p->indexed_arrays && op.kind == ACT_TEST && op.count == 2 &&
        !spelling(p->source, r->words[1].bytes, "OPTARG") &&
        r->words[0].role == ACT_LITERAL &&
        spelling(p->source, r->words[0].bytes, "-v") &&
        r->words[1].role == ACT_LITERAL) {
      shell_source_span_t target = r->words[1].bytes;
      if (!target.start ||
          (p->source[target.start - 1] != '\'' &&
           p->source[target.start - 1] != '"') ||
          (!act_array_target(p->source, target, &op.prefix) &&
           !(p->numbers && act_computed_target(p->source, target, &op.prefix))))
        return SHELL_DEP_EUNMODELED;
    }
    if (op.kind == ACT_BATCH &&
        (r->words[i].role == ACT_VALUES || r->words[i].role == ACT_KEYS ||
         r->words[i].role == ACT_ELEMENT || r->words[i].role == ACT_CHOICE)) {
      if (!function && !p->positionals && r->words[i].other == ACT_INDEX)
        return SHELL_DEP_EUNMODELED;
      p->words[p->used++] = r->words[i];
      continue;
    }
    if (r->words[i].role == ACT_WINDOW) {
      if (!p->numbers ||
          (r->words[i].other == ACT_VALUES ? !p->indexed_arrays
                                           : (!function && !p->positionals)) ||
          (op.kind != ACT_REQUEST && op.kind != ACT_CALL &&
           op.kind != ACT_REPLACE))
        return SHELL_DEP_EUNMODELED;
    } else if (r->words[i].role == ACT_CALC) {
      if (op.kind != ACT_ASSIGN && op.kind != ACT_LOCAL &&
          op.kind != ACT_REQUEST && op.kind != ACT_CALL &&
          op.kind != ACT_TEST && op.kind != ACT_PRINT_STREAM &&
          op.kind != ACT_PRINT_SET && op.kind != ACT_CAPTURE_PRINT &&
          op.kind != ACT_REPLACE && op.kind != ACT_BREAK &&
          op.kind != ACT_CONTINUE && op.kind != ACT_SHIFT &&
          op.kind != ACT_RETURN_VALUE && op.kind != ACT_TERMINATE_VALUE &&
          op.kind != ACT_OPTIONS)
        return SHELL_DEP_EUNMODELED;
    } else if (r->words[i].role == ACT_MATCH) {
      if (op.kind != ACT_ASSIGN && op.kind != ACT_LOCAL &&
          op.kind != ACT_REQUEST && op.kind != ACT_CALL &&
          op.kind != ACT_PRINT_STREAM && op.kind != ACT_PRINT_SET &&
          op.kind != ACT_CAPTURE_PRINT && op.kind != ACT_REPLACE &&
          op.kind != ACT_OPTIONS &&
          (r->words[i].limited ||
           (op.kind != ACT_RETURN_VALUE && op.kind != ACT_TERMINATE_VALUE)))
        return SHELL_DEP_EUNMODELED;
      p->uses_matches = true;
    } else if (r->words[i].role == ACT_SCAN_INDEX) {
      if (op.kind != ACT_REQUEST && op.kind != ACT_CALL &&
          op.kind != ACT_ASSIGN && op.kind != ACT_LOCAL &&
          op.kind != ACT_PRINT_STREAM && op.kind != ACT_TEST &&
          op.kind != ACT_REPLACE)
        return SHELL_DEP_EUNMODELED;
      p->uses_parser = true;
    } else if (r->words[i].role == ACT_SIZE) {
      if (!p->indexed_arrays || op.kind != ACT_TEST)
        return SHELL_DEP_EUNMODELED;
    } else if (r->words[i].role == ACT_ELEMENT) {
      if (!function && !p->positionals && r->words[i].other == ACT_INDEX)
        return SHELL_DEP_EUNMODELED;
      if (!p->indexed_arrays ||
          (op.kind != ACT_REQUEST && op.kind != ACT_CALL &&
           op.kind != ACT_ASSIGN && op.kind != ACT_LOCAL &&
           op.kind != ACT_PATH && op.kind != ACT_LOCAL_PATH &&
           op.kind != ACT_OPTIONS && op.kind != ACT_MASK && op.kind != ACT_CD &&
           op.kind != ACT_TEST && op.kind != ACT_REPLACE &&
           op.kind != ACT_PRINT_SET && op.kind != ACT_PRINT_STREAM &&
           op.kind != ACT_CAPTURE_PRINT && op.kind != ACT_INCLUDE &&
           op.kind != ACT_RETURN_VALUE && op.kind != ACT_TERMINATE_VALUE &&
           op.kind != ACT_SHIFT && op.kind != ACT_BREAK &&
           op.kind != ACT_CONTINUE))
        return SHELL_DEP_EUNMODELED;
    } else if (r->words[i].role == ACT_VALUES || r->words[i].role == ACT_KEYS) {
      if (!p->indexed_arrays ||
          (op.kind != ACT_REQUEST && op.kind != ACT_CALL &&
           op.kind != ACT_OPTIONS && op.kind != ACT_REPLACE &&
           op.kind != ACT_TEST && op.kind != ACT_PRINT_SET &&
           op.kind != ACT_PRINT_STREAM && op.kind != ACT_CAPTURE_PRINT &&
           op.kind != ACT_INCLUDE))
        return SHELL_DEP_EUNMODELED;
    } else if (r->words[i].role == ACT_MEMBER) {
      if (!p->foreground_pipes || !p->results ||
          (op.kind != ACT_ASSIGN && op.kind != ACT_LOCAL &&
           op.kind != ACT_RETURN_VALUE && op.kind != ACT_TERMINATE_VALUE &&
           op.kind != ACT_TEST))
        return SHELL_DEP_EUNMODELED;
      int index = r->words[i].index;
      op.stage_reverse = index < 0;
      op.stage_index = (unsigned)(index < 0 ? -index : index);
      op.stage_count = r->words[i].limited;
    } else if (r->words[i].role == ACT_COUNT) {
      if (!p->results || op.kind != ACT_TEST || (!function && !p->positionals))
        return SHELL_DEP_EUNMODELED;
    } else if (r->words[i].role == ACT_RESULT) {
      if (!p->results ||
          (op.kind != ACT_ASSIGN && op.kind != ACT_LOCAL &&
           op.kind != ACT_RETURN_VALUE && op.kind != ACT_TERMINATE_VALUE &&
           op.kind != ACT_TEST))
        return SHELL_DEP_EUNMODELED;
    } else if (r->words[i].role == ACT_CHOICE) {
      if (op.kind != ACT_PRINT_SET && op.kind != ACT_PRINT_STREAM &&
          op.kind != ACT_CAPTURE_PRINT && op.kind != ACT_ASSIGN &&
          op.kind != ACT_OPTIONS && op.kind != ACT_MASK && op.kind != ACT_CD &&
          op.kind != ACT_LOCAL && op.kind != ACT_REQUEST &&
          op.kind != ACT_CALL && op.kind != ACT_REPLACE &&
          op.kind != ACT_TEST && op.kind != ACT_SHIFT && op.kind != ACT_BREAK &&
          op.kind != ACT_CONTINUE && op.kind != ACT_RETURN_VALUE &&
          op.kind != ACT_TERMINATE_VALUE)
        return SHELL_DEP_EUNMODELED;
    } else if (r->words[i].role == ACT_PRODUCT) {
      if ((!p->products && !p->collecting) ||
          (op.kind != ACT_REQUEST && op.kind != ACT_CALL &&
           op.kind != ACT_REPLACE && op.kind != ACT_PRINT_STREAM &&
           op.kind != ACT_OPTIONS))
        return SHELL_DEP_EUNMODELED;
      if (p->collecting) {
        p->words[p->used++] = r->words[i];
        continue;
      }
      const shell_product_t *site =
          shell_product_site(p->products, r->words[i].bytes);
      if (!site)
        return SHELL_DEP_EUNMODELED;
      act_word_t expansion = r->words[i];
      expansion.index = (int)(site - p->products->items);
      p->words[p->used++] = expansion;
      continue;
    } else if (r->words[i].role == ACT_PATHNAME) {
      if (op.kind != ACT_OPTIONS && op.kind != ACT_REQUEST &&
          op.kind != ACT_REPLACE && op.kind != ACT_CALL)
        return SHELL_DEP_EUNMODELED;
      p->uses_patterns = true;
    } else if (!function && !p->positionals &&
               r->words[i].role != ACT_LITERAL && r->words[i].role != ACT_NAMED)
      return SHELL_DEP_EUNMODELED;
    p->words[p->used++] = r->words[i];
  }
  if (r->background) {
    if (op.kind != ACT_CALL && op.kind != ACT_REQUEST)
      return SHELL_DEP_EUNMODELED;
    op.background = true;
    p->uses_jobs = true;
  }
  p->ops[p->count++] = op;
  return SHELL_DEP_OK;
}
static bool length_predicate(const char *s, unsigned pos, unsigned end,
                             act_op_t *op, bool function, bool arrays) {
  bool arity = function && end - pos >= 2 && !memcmp(s + pos, "$#", 2);
  shell_source_span_t name = {0};
  if (arity)
    pos = blanks(s, pos + 2, end);
  else {
    if (end - pos < 6u || memcmp(s + pos, "${#", 3u))
      return false;
    unsigned begin = pos + 3u;
    pos = begin;
    while (pos < end && s[pos] != '}')
      ++pos;
    name = (shell_source_span_t){begin, pos - begin};
    if (pos == end)
      return false;
    if (arrays && name.length > 3 && (s[pos - 2] == '@' || s[pos - 2] == '*') &&
        s[pos - 3] == '[' && s[pos - 1] == ']') {
      name.length -= 3;
      if (!identifier(s, name) ||
          !shell_builtin_plain_scalar_name(s + begin, name.length))
        return false;
      op->prefix = (act_word_t){.role = ACT_SIZE, .bytes = name};
    } else if (arrays && act_array_target(s, name, &op->prefix)) {
      if (!function && op->prefix.other == ACT_INDEX)
        return false;
    } else if (function && name.length && s[begin] >= '1' && s[begin] <= '9') {
      unsigned at = begin;
      if (name.length > 2 || !slice_decimal(s, pos, &at, &op->definition) ||
          at != pos)
        return false;
    } else if (!identifier(s, name) ||
               !shell_builtin_plain_scalar_name(s + begin, name.length))
      return false;
    pos = blanks(s, pos + 1u, end);
  }
  if (pos == end &&
      (op->prefix.role == ACT_SIZE || op->prefix.role == ACT_ELEMENT)) {
    op->kind = ACT_LENGTH;
    op->value = ACT_NE;
    return true;
  }
  if (pos == end)
    return false;
  char c = s[pos++];
  bool eq = pos < end && s[pos] == '=';
  act_compare_t compare;
  if (c == '<')
    compare = eq ? ACT_LE : ACT_LT;
  else if (c == '>')
    compare = eq ? ACT_GE : ACT_GT;
  else if (c == '=' && eq)
    compare = ACT_EQ;
  else if (c == '!' && eq)
    compare = ACT_NE;
  else
    return false;
  pos = blanks(s, pos + eq, end);
  unsigned limit;
  if (!slice_decimal(s, end, &pos, &limit) || blanks(s, pos, end) != end)
    return false;
  op->kind = arity            ? ACT_ARITY_COMPARE
             : op->definition ? ACT_ARG_LENGTH
                              : ACT_LENGTH;
  op->value = (unsigned char)compare;
  op->head = name;
  op->count = limit;
  return true;
}
/* Compound redirects are parsed once, after the body range. The
 * resulting actions run at entry, even for an empty selected branch. */
static shell_dep_error_t compound_setup(act_program_t *p, act_op_t *op,
                                        unsigned end, unsigned *after) {
  const char *s = p->source;
  op->first_action = p->redirects;
  for (;;) {
    unsigned at = blanks(s, *after, end), pos, dst;
    if (at >= end || (!(s[at] == '&' && at + 1u < end && s[at + 1] == '>') &&
                      !act_fd_prefix(s, at, end, &pos, &dst)))
      break;
    if (p->redirects == ACT_WORDS)
      return SHELL_DEP_ETRUNC;
    act_redir_t *a = p->redirect + p->redirects;
    if (!act_fd_parse(s, at, end, a, after) ||
        (a->target.role == ACT_CHOICE && !p->choices) ||
        (a->target.role == ACT_ELEMENT && !p->indexed_arrays))
      return SHELL_DEP_EUNMODELED;
    ++p->redirects;
    ++op->actions;
  }
  return SHELL_DEP_OK;
}
static SHELL_NONNULL(1, 6) shell_dep_error_t
    condition(act_program_t *p, unsigned at, unsigned end, bool negate,
              act_link_t link, act_request_t *tail) {
  shell_conditional_t tree;
  shell_conditional_effect_tree(p->source, end, at, &tree);
  if (tree.frame == SHELL_CONDITIONAL_LIMIT || p->count == ACT_OPS ||
      tree.count > ACT_OPS - p->nodes)
    return SHELL_DEP_ETRUNC;
  if (tree.frame != SHELL_CONDITIONAL_COMPLETE || !tree.count)
    return SHELL_DEP_EUNMODELED;
  for (unsigned j = 0; j < tree.count; ++j) {
    shell_condition_node_t node = tree.nodes[j];
    shell_conditional_predicate_t pred = node.primary.predicate;
    if (node.operation == SHELL_CONDITION_PRIMARY &&
        pred == SHELL_CONDITIONAL_DECIMAL_CAPTURE)
      p->uses_matches = true;
    if (node.operation != SHELL_CONDITION_PRIMARY) {
      node.left += (uint16_t)p->nodes;
      node.right += (uint16_t)p->nodes;
    }
    if (node.operation == SHELL_CONDITION_PRIMARY &&
        (pred != SHELL_CONDITIONAL_DECIMAL_CAPTURE &&
         pred != SHELL_CONDITIONAL_STRING_NONEMPTY &&
         pred != SHELL_CONDITIONAL_STRING_EMPTY &&
         pred != SHELL_CONDITIONAL_VARIABLE_SET &&
         !shell_conditional_pattern(pred) &&
         pred != SHELL_CONDITIONAL_POSITIONAL_SET &&
         !shell_conditional_numeric(pred) &&
         pred != SHELL_CONDITIONAL_STRING_EQUAL &&
         pred != SHELL_CONDITIONAL_STRING_NOT_EQUAL))
      return SHELL_DEP_EUNMODELED;
    if (node.operation == SHELL_CONDITION_PRIMARY)
      for (unsigned k = 0; k < node.primary.operand_count; k++) {
        act_word_t reg;
        shell_source_span_t field = {(unsigned)node.primary.operands[k],
                                     (unsigned)node.primary.operand_lengths[k]};
        if (act_match_word(p->source, field, false, &reg))
          p->uses_matches = true;
      }
    p->predicates[p->nodes + j] = node;
  }
  p->ops[p->count++] = (act_op_t){.kind = ACT_CONDITION,
                                  .site = {at, (unsigned)tree.after - at},
                                  .negated = negate,
                                  .incoming = link,
                                  .definition = p->nodes + tree.root};
  p->nodes += tree.count;
  shell_dep_error_t st = connector(p->source, (unsigned)tree.after, end, tail);
  return st == SHELL_DEP_OK && !tail->background ? SHELL_DEP_OK
                                                 : SHELL_DEP_EUNMODELED;
}
static shell_dep_error_t record_test(act_program_t *p, unsigned at,
                                     unsigned end, bool negate, act_link_t link,
                                     act_request_t *tail) {
  const char *s = p->source;
  unsigned flag = blanks(s, at + 2, end);
  if (flag == at + 2 || end - flag < 3 || s[flag] != '-' ||
      (s[flag + 1] != 'n' && s[flag + 1] != 'z'))
    return SHELL_DEP_EUNMODELED;
  unsigned arg = blanks(s, flag + 2, end);
  if (arg == flag + 2 || arg >= end)
    return SHELL_DEP_EUNMODELED;
  size_t after;
  if (!shell_source_skip_shell_word(s, end, arg, &after) || after <= arg ||
      after > end)
    return SHELL_DEP_EUNMODELED;
  shell_source_span_t word = {arg, (unsigned)after - arg}, name;
  if (!job_ref(s, word, true, &name) || !name.length)
    return SHELL_DEP_EUNMODELED;
  unsigned close = blanks(s, (unsigned)after, end);
  if (close == after || end - close < 2 || memcmp(s + close, "]]", 2))
    return SHELL_DEP_EUNMODELED;
  if (p->count == ACT_OPS || p->used > ACT_WORDS - 2u)
    return SHELL_DEP_ETRUNC;
  p->ops[p->count++] = (act_op_t){.kind = ACT_TEST,
                                  .site = {at, close + 2u - at},
                                  .incoming = link,
                                  .negated = negate,
                                  .words = p->used,
                                  .count = 2};
  p->words[p->used++] = (act_word_t){.bytes = {flag, 2}};
  p->words[p->used++] = (act_word_t){.role = ACT_NAMED, .bytes = name};
  shell_dep_error_t st = connector(s, close + 2, end, tail);
  if (st != SHELL_DEP_OK || tail->background)
    return SHELL_DEP_EUNMODELED;
  return SHELL_DEP_OK;
}
static shell_dep_error_t compile_record(act_program_t *p, unsigned at,
                                        unsigned end, act_link_t link,
                                        bool negate, act_request_t *tail) {
  const char *s = p->source;
  unsigned stop = at;
  while (stop < end && !shell_ascii_in(";&|<>\n", s[stop]))
    ++stop;
  /* An unquoted decimal immediately followed by a redirect belongs
   * to setup. Never accept it as the value of -u, -N, -n or -d. */
  if (stop < end && (s[stop] == '<' || s[stop] == '>')) {
    unsigned first = stop;
    while (first > at && shell_ascii_digit((unsigned char)s[first - 1u]))
      --first;
    if (first > at && (s[first - 1u] == ' ' || s[first - 1u] == '\t'))
      stop = first;
  }
  shell_record_entry_t entry = {.ordinary_targets = true,
                                .character_mode =
                                    SHELL_DEP_ENTRY_CHARACTERS_C_POSIX};
  entry.known_ifs = p->io->inputs->known_ifs;
  entry.ifs = p->io->inputs->ifs;
  shell_record_guard_plan_t plan;
  bool vector = false;
  shell_record_status_t decoded = shell_record_activation_guard(
      (shell_record_bytes_t){s + at, stop - at}, &entry, &plan,
      p->indexed_arrays && p->io->inputs->array_indices.length ? &vector
                                                               : NULL);
  if (decoded != SHELL_RECORD_OK)
    return decoded == SHELL_RECORD_LIMITED ? SHELL_DEP_ETRUNC
                                           : SHELL_DEP_EUNMODELED;
  shell_record_reader_t reader = plan.loop.reader;
  unsigned destinations = reader.target_count ? reader.target_count : 1u;
  if (!reader.target_count && !p->io->inputs->reply.length)
    return SHELL_DEP_EUNMODELED;
  if (p->count == ACT_OPS || destinations > SHELL_ACT_ARGS ||
      destinations > ACT_WORDS - p->used)
    return SHELL_DEP_ETRUNC;
  act_op_t op = {.kind = vector ? ACT_READ_ARRAY : ACT_RECORD,
                 .site = {at, stop - at},
                 .incoming = link,
                 .negated = negate,
                 .reader = reader,
                 .input_fd = plan.loop.fd,
                 .words = p->used,
                 .count = destinations};
  for (unsigned j = 0; j < op.count; ++j) {
    if (!reader.target_count) {
      p->words[p->used++] = (act_word_t){.bytes = p->io->inputs->reply};
      continue;
    }
    if (vector) {
      shell_record_bytes_t t = plan.targets[j];
      op.head =
          (shell_source_span_t){(unsigned)(t.data - s), (unsigned)t.length};
      if (!act_array_name(s, op.head))
        return SHELL_DEP_EUNMODELED;
    }
    shell_record_bytes_t target = plan.targets[j];
    p->words[p->used++] = (act_word_t){
        .bytes = {(unsigned)(target.data - s), (unsigned)target.length}};
  }
  shell_dep_error_t setup = compound_setup(p, &op, end, &stop);
  if (setup != SHELL_DEP_OK)
    return setup;
  shell_dep_error_t st = connector(s, stop, end, tail);
  if (st != SHELL_DEP_OK || tail->background)
    return SHELL_DEP_EUNMODELED;
  p->ops[p->count++] = op;
  return SHELL_DEP_OK;
}
/* A capture is an entire assignment, not a component of a command
 * prefix. Scan one complete word, then lower exactly one inner request. */
static shell_dep_error_t capture_word(act_program_t *p, unsigned at,
                                      unsigned end, bool function,
                                      shell_source_span_t iterator,
                                      act_link_t link, act_request_t *tail,
                                      bool *found) {
  *found = false;
  const char *s = p->source;
  bool local = end - at > 6 && !memcmp(s + at, "local", 5) &&
               (s[at + 5] == ' ' || s[at + 5] == '\t');
  bool exporting = end - at > 7 && !memcmp(s + at, "export", 6) &&
                   (s[at + 6] == ' ' || s[at + 6] == '\t');
  if (local || exporting)
    at = blanks(s, at + (local ? 5u : 6u), end);
  unsigned eq = at;
  while (eq < end && (shell_ascii_alnum((unsigned char)s[eq]) || s[eq] == '_'))
    eq++;
  bool quoted = end - eq >= 6 && !memcmp(s + eq, "=\"$(", 4);
  if (!quoted && (end - eq < 4 || memcmp(s + eq, "=$(", 3)))
    return SHELL_DEP_OK;
  *found = true;
  shell_source_span_t name = {at, eq - at};
  if (!identifier(s, name) ||
      !shell_builtin_plain_scalar_name(s + at, name.length))
    return SHELL_DEP_EUNMODELED;
  size_t after;
  if (!shell_source_skip_shell_word(s, end, at, &after) || after <= eq + 3u ||
      after > end || (quoted && s[after - 1u] != '"') ||
      s[after - 1u - (unsigned)quoted] != ')')
    return SHELL_DEP_EUNMODELED;
  unsigned stop = (unsigned)after - 1u - (unsigned)quoted;
  act_request_t inner;
  shell_dep_error_t st =
      read_request(false, p->indexed_arrays, false, false, p->choices, NULL, s,
                   eq + 3u + (unsigned)quoted, stop, iterator, &inner);
  if (st != SHELL_DEP_OK)
    return st;
  if (inner.after != stop || inner.site.start + inner.site.length > stop ||
      blanks(s, inner.site.start + inner.site.length, stop) != stop ||
      inner.assign || inner.save || inner.local || inner.background ||
      inner.override_path || inner.environment_name.length || inner.exporting)
    return SHELL_DEP_EUNMODELED;
  if (local && !function)
    return SHELL_DEP_EUNMODELED;
  bool pwd = spelling(s, inner.head, "pwd");
  bool mask = spelling(s, inner.head, "umask");
  bool builtin = mask || pwd || spelling(s, inner.head, "printf");
  if (!builtin && p->io)
    return SHELL_DEP_EUNMODELED;
  if (builtin)
    inner.capture = name;
  st = emit_request(p, &inner, link, function);
  if (st != SHELL_DEP_OK)
    return st;
  if (p->ops[p->count - 1u].kind != (mask      ? ACT_MASK_CAPTURE
                                     : pwd     ? ACT_CAPTURE_PWD
                                     : builtin ? ACT_CAPTURE_PRINT
                                               : ACT_REQUEST))
    return SHELL_DEP_EUNMODELED;
  p->ops[p->count - 1u].capture = name;
  p->ops[p->count - 1u].declare_capture = local;
  p->ops[p->count - 1u].exporting = exporting;
  st = connector(s, (unsigned)after, end, tail);
  if (st != SHELL_DEP_OK || tail->background)
    return SHELL_DEP_EUNMODELED;
  return SHELL_DEP_OK;
}
static shell_dep_error_t
compile_list(act_program_t *p, const act_inventory_t *inv, unsigned start,
             unsigned end, bool function, shell_source_span_t iterator,
             unsigned depth) {
  if (depth > 8u)
    return SHELL_DEP_ETRUNC;
  const char *s = p->source;
  unsigned at = newlines(s, start, end);
  if (at >= end)
    return SHELL_DEP_EUNMODELED;
  act_link_t link = ACT_ALWAYS;
  while (at < end) {
    if (p->coprocess.length) {
      act_op_t writer;
      unsigned after;
      if (act_writer_statement(s, at, end, p->coprocess, &writer, &after) ==
          SHELL_DEP_OK) {
        if (link != ACT_ALWAYS || p->used == ACT_WORDS || p->count == ACT_OPS)
          return link != ACT_ALWAYS ? SHELL_DEP_EUNMODELED : SHELL_DEP_ETRUNC;
        writer.words = p->used;
        p->words[p->used++] = (act_word_t){.bytes = p->coprocess};
        p->ops[p->count++] = writer;
        at = newlines(s, after, end);
        continue;
      }
    }
    bool invert_number = false;
    if (p->numbers && s[at] == '!' && at + 1 < end &&
        (s[at + 1] == ' ' || s[at + 1] == '\t')) {
      unsigned pos = blanks(s, at + 1, end);
      if (end - pos >= 2 && s[pos] == '(' && s[pos + 1] == '(') {
        at = pos;
        invert_number = true;
      }
    }
    bool invert_group = false;
    unsigned marker = at;
    if ((p->subshells || p->braces) && s[at] == '!' && at + 1u < end &&
        (s[at + 1] == ' ' || s[at + 1] == '\t')) {
      unsigned pos = blanks(s, at + 1, end);
      bool eligible = pos < end && p->subshells && s[pos] == '(';
      if (p->braces)
        for (size_t j = 0; j < inv->count; ++j)
          if (inv->spans[j].start == pos)
            eligible = true;
      if (eligible) {
        at = pos;
        invert_group = true;
      }
    }
    const shell_loop_span_t *span = NULL;
    for (size_t j = 0; j < inv->count; ++j)
      if (inv->spans[j].start == at) {
        span = inv->spans + j;
        break;
      }
    if (invert_number && span)
      return SHELL_DEP_EUNMODELED;
    if (invert_group &&
        (!span || (!p->braces && span->kind != SHELL_LOOP_CHILD)))
      return SHELL_DEP_EUNMODELED;
    if (span) {
      bool guarded =
          span->kind == SHELL_LOOP_WHILE || span->kind == SHELL_LOOP_UNTIL;
      if (span->end > end || (span->has_elif && !p->extended_loops) ||
          (guarded ? !p->extended_loops
                   : (span->kind != SHELL_LOOP_BRACE &&
                      span->kind != SHELL_LOOP_CHILD &&
                      span->kind != SHELL_LOOP_FOR_LIST &&
                      span->kind != SHELL_LOOP_FOR_ARITHMETIC &&
                      span->kind != SHELL_LOOP_IF &&
                      !(p->case_dispatch && span->kind == SHELL_LOOP_CASE))))
        return SHELL_DEP_EUNMODELED;
      if (p->count == ACT_OPS)
        return SHELL_DEP_ETRUNC;
      act_op_t *owner = p->ops + p->count++;
      *owner =
          (act_op_t){.incoming = link, .site = {at, (unsigned)span->end - at}};
      shell_dep_error_t err;
      unsigned after = (unsigned)span->end;
      act_op_t *wrapper = NULL;
      owner->negated = invert_group;
      if (p->braces && p->io && span->kind != SHELL_LOOP_CHILD &&
          span->kind != SHELL_LOOP_BRACE) {
        err = compound_setup(p, owner, end, &after);
        if (err != SHELL_DEP_OK)
          return err;
        if (owner->actions) {
          if (p->count == ACT_OPS)
            return SHELL_DEP_ETRUNC;
          wrapper = owner;
          wrapper->kind = ACT_GROUP;
          owner = p->ops + p->count++;
          *owner = (act_op_t){.site = wrapper->site};
        }
      }
      if (span->kind == SHELL_LOOP_BRACE) {
        owner->kind = ACT_GROUP;
        err = compile_list(p, inv, (unsigned)span->body_start,
                           (unsigned)span->body_end, function, iterator,
                           depth + 1u);
        if (err != SHELL_DEP_OK)
          return err;
      } else if (span->kind == SHELL_LOOP_CHILD) {
        p->has_children = true;
        owner->negated = invert_group;
        owner->site =
            (shell_source_span_t){marker, (unsigned)span->end - marker};
        owner->kind = ACT_CHILD;
        unsigned enclosing = p->lexical_loops;
        p->lexical_loops = 0;
        err = compile_list(p, inv, (unsigned)span->body_start,
                           (unsigned)span->body_end, function, iterator,
                           depth + 1u);
        p->lexical_loops = enclosing;
        if (err != SHELL_DEP_OK)
          return err;
      } else if (span->kind == SHELL_LOOP_CASE) {
        owner->kind = ACT_CASE;
        shell_source_span_t word = {
            (unsigned)span->words_start,
            (unsigned)(span->words_end - span->words_start)};
        err = act_selector(p, word, function || p->positionals, owner);
        if (err == SHELL_DEP_EUNMODELED)
          err = act_case_parts(p, word, function || p->positionals, owner);
        if (err != SHELL_DEP_OK)
          return err;
        size_t parent = (size_t)(span - inv->spans) + 1u;
        for (size_t k = parent;
             k < inv->count && inv->spans[k].start < span->end; ++k) {
          const shell_loop_span_t *part = inv->spans + k;
          if (part->kind != SHELL_LOOP_CASE_ARM || part->case_parent != parent)
            continue;
          if (p->count == ACT_OPS)
            return SHELL_DEP_ETRUNC;
          act_op_t *arm = p->ops + p->count++;
          err = act_lower_arm(p, part, function || p->positionals, arm);
          if (err == SHELL_DEP_OK && arm->prefix.role == ACT_ELEMENT &&
              (!p->indexed_arrays || (!function && !p->positionals &&
                                      arm->prefix.other == ACT_INDEX)))
            return SHELL_DEP_EUNMODELED;
          if (err == SHELL_DEP_OK && !function && !p->positionals &&
              arm->prefix.role == ACT_INDEX)
            return SHELL_DEP_EUNMODELED;
          if (err != SHELL_DEP_OK)
            return err;
          unsigned from =
              newlines(s, (unsigned)part->body_start, (unsigned)part->body_end);
          if (from < part->body_end) {
            err = compile_list(p, inv, from, (unsigned)part->body_end, function,
                               iterator, depth + 1u);
            if (err != SHELL_DEP_OK)
              return err;
          }
          arm->end = p->count;
        }
      } else if (span->kind == SHELL_LOOP_FOR_ARITHMETIC) {
        if (!p->numbers || !p->extended_loops)
          return SHELL_DEP_EUNMODELED;
        shell_arithmetic_for_source_t header;
        if (!shell_tokenizer_arithmetic_for_source(s, end, at, &header))
          return SHELL_DEP_EUNMODELED;
        if (ACT_WORDS - p->used < 3)
          return SHELL_DEP_ETRUNC;
        owner->kind = ACT_COUNTED;
        owner->words = p->used;
        for (unsigned j = 0; j < 3; ++j)
          p->words[p->used++] =
              (act_word_t){.bytes = {(unsigned)header.fields.starts[j],
                                     (unsigned)header.fields.lengths[j]}};
        ++p->lexical_loops;
        err = compile_list(p, inv, (unsigned)span->body_start,
                           (unsigned)span->body_end, function, iterator,
                           depth + 1u);
        --p->lexical_loops;
        if (err)
          return err;
      } else if (guarded) {
        owner->kind = span->kind == SHELL_LOOP_WHILE ? ACT_WHILE : ACT_UNTIL;
        unsigned enclosing = p->lexical_loops;
        p->lexical_loops = 0;
        err = compile_list(p, inv, (unsigned)span->guard_start,
                           (unsigned)span->guard_end, function, iterator,
                           depth + 1u);
        if (err != SHELL_DEP_OK)
          return err;
        owner->then_start = p->count;
        p->lexical_loops = enclosing + 1u;
        err = compile_list(p, inv, (unsigned)span->body_start,
                           (unsigned)span->body_end, function, iterator,
                           depth + 1u);
        p->lexical_loops = enclosing;
        if (err != SHELL_DEP_OK)
          return err;
      } else if (span->kind == SHELL_LOOP_IF) {
        owner->kind = ACT_IF;
        err = compile_list(p, inv, (unsigned)span->guard_start,
                           (unsigned)span->guard_end, function, iterator,
                           depth + 1u);
        if (err != SHELL_DEP_OK)
          return err;
        owner->then_start = p->count;
        err = compile_list(p, inv, (unsigned)span->body_start,
                           (unsigned)span->body_end, function, iterator,
                           depth + 1u);
        if (err != SHELL_DEP_OK)
          return err;
        owner->else_start = p->count;
        if (span->else_start) {
          /* An elif is a synthetic nested if sharing the closing fi. A
           * misaligned alternative must not become an ordinary command. */
          if (span->has_elif) {
            bool found = false;
            for (size_t k = (size_t)(span - inv->spans) + 1u;
                 k < inv->count && inv->spans[k].start <= span->else_start; ++k)
              if (inv->spans[k].start == span->else_start &&
                  inv->spans[k].kind == SHELL_LOOP_IF &&
                  inv->spans[k].end == span->else_end)
                found = true;
            if (!found)
              return SHELL_DEP_EUNMODELED;
          }
          err = compile_list(p, inv, (unsigned)span->else_start,
                             (unsigned)span->else_end, function, iterator,
                             depth + 1u);
          if (err != SHELL_DEP_OK)
            return err;
        }
      } else {
        if (iterator.length && !p->extended_loops)
          return SHELL_DEP_EUNMODELED;
        if (span->words_start) {
          if (!p->extended_loops)
            return SHELL_DEP_EUNMODELED;
          err = act_list_words(p, (unsigned)span->words_start,
                               (unsigned)span->words_end,
                               function || p->positionals, owner);
          if (err != SHELL_DEP_OK)
            return err;
          owner->kind = ACT_LIST;
        } else {
          if (!function && !p->positionals)
            return SHELL_DEP_EUNMODELED;
          owner->kind = ACT_FOR;
        }
        shell_source_span_t name = {
            (unsigned)span->name_start,
            (unsigned)(span->name_end - span->name_start)};
        if (!identifier(s, name) ||
            !shell_builtin_plain_scalar_name(s + name.start, name.length))
          return SHELL_DEP_EUNMODELED;
        owner->head = name;
        unsigned first = p->count;
        ++p->lexical_loops;
        err =
            compile_list(p, inv, (unsigned)span->body_start,
                         (unsigned)span->body_end, function, name, depth + 1u);
        --p->lexical_loops;
        if (err != SHELL_DEP_OK)
          return err;
        /* References use the live dynamic store. The immutable snapshot
         * determines only the next iteration's assignment, not post-call reads.
         */
        for (unsigned j = first; j < p->count; ++j)
          if (p->ops[j].kind == ACT_CALL && !p->defs[p->ops[j].definition].end)
            return SHELL_DEP_EUNMODELED;
      }
      owner->end = p->count;
      act_request_t tail;
      if (wrapper)
        wrapper->end = p->count;
      if (p->io && (owner->kind == ACT_GROUP || owner->kind == ACT_CHILD)) {
        err = compound_setup(p, owner, end, &after);
        if (err != SHELL_DEP_OK)
          return err;
      }
      err = connector(s, after, end, &tail);
      if (err != SHELL_DEP_OK)
        return err;
      if (tail.background)
        return SHELL_DEP_EUNMODELED;
      link = tail.next;
      at = newlines(s, tail.after, end);
      continue;
    }
    act_request_t request;
    if (p->indexed_arrays) {
      unsigned after;
      bool local = function && end - at > 9 && !memcmp(s + at, "local -a ", 9);
      unsigned start = local ? blanks(s, at + 9u, end) : at;
      if (start >= end)
        return SHELL_DEP_EUNMODELED;
      shell_dep_error_t st = act_array_compile(p, start, end, link, &after);
      if (local && st == SHELL_DEP_OK) {
        if (after == start || p->ops[p->count - 1u].kind != ACT_ARRAY_BUILD)
          return SHELL_DEP_EUNMODELED;
        act_op_t *array = p->ops + p->count - 1u;
        array->kind = ACT_ARRAY_LOCAL;
        array->site = (shell_source_span_t){at, after - at};
      }
      if (st != SHELL_DEP_OK)
        return st;
      if (after != at) {
        st = connector(s, after, end, &request);
        if (st != SHELL_DEP_OK || request.background)
          return SHELL_DEP_EUNMODELED;
        link = request.next;
        at = newlines(s, request.after, end);
        continue;
      }
    }
    if (s[at] == '(') {
      size_t start_expr, end_expr, after;
      if (shell_source_arithmetic_command(s, end, at, &start_expr, &end_expr,
                                          &after) !=
          SHELL_ARITHMETIC_FRAME_COMPLETE)
        return SHELL_DEP_EUNMODELED;
      unsigned q = blanks(s, (unsigned)start_expr, (unsigned)end_expr);
      if (p->count == ACT_OPS)
        return SHELL_DEP_ETRUNC;
      act_op_t item = {.incoming = link, .site = {at, (unsigned)after - at}};
      if ((function || p->positionals) && end_expr - q >= 2u && s[q] == '$' &&
          s[q + 1] == '#' && blanks(s, q + 2u, (unsigned)end_expr) == end_expr)
        item.kind = ACT_ARITY;
      else if (!length_predicate(s, q, (unsigned)end_expr, &item,
                                 function || p->positionals,
                                 p->indexed_arrays)) {
        if (!p->numbers)
          return SHELL_DEP_EUNMODELED;
        item.kind = ACT_NUMBER;
        item.head = (shell_source_span_t){(unsigned)start_expr,
                                          (unsigned)(end_expr - start_expr)};
      }
      item.negated = invert_number;
      p->ops[p->count++] = item;
      shell_dep_error_t err = connector(s, (unsigned)after, end, &request);
      if (err != SHELL_DEP_OK)
        return err;
      if (request.background)
        return SHELL_DEP_EUNMODELED;
      link = request.next;
      at = newlines(s, request.after, end);
      continue;
    }
    if (p->scalar_output) {
      bool found;
      shell_dep_error_t capture =
          capture_word(p, at, end, function, iterator, link, &request, &found);
      if (capture != SHELL_DEP_OK)
        return capture;
      if (found) {
        at = newlines(s, request.after, end);
        link = request.next;
        continue;
      }
    }
    bool negate = s[at] == '!' && at + 1u < end &&
                  (s[at + 1u] == ' ' || s[at + 1u] == '\t');
    if (negate)
      at = blanks(s, at + 1u, end);
    if (p->conditions && end - at >= 2 && !memcmp(s + at, "[[", 2)) {
      shell_dep_error_t st = condition(p, at, end, negate, link, &request);
      if (st)
        return st;
      at = newlines(s, request.after, end);
      link = request.next;
      continue;
    }
    if (p->io && p->io->inputs && p->extended_loops && end - at >= 2u &&
        !memcmp(s + at, "[[", 2)) {
      shell_dep_error_t st = record_test(p, at, end, negate, link, &request);
      if (st != SHELL_DEP_OK)
        return st;
      link = request.next;
      at = newlines(s, request.after, end);
      continue;
    }
    if (p->io && p->io->inputs && end - at >= 4u &&
        (!memcmp(s + at, "IFS=", 4) ||
         (!memcmp(s + at, "read", 4) &&
          (at + 4 == end || shell_ascii_in(" \t;&|<>\n", s[at + 4]))))) {
      shell_dep_error_t st = compile_record(p, at, end, link, negate, &request);
      if (st != SHELL_DEP_OK)
        return st;
      link = request.next;
      at = newlines(s, request.after, end);
      continue;
    }
    unsigned first_leaf = p->count;
    for (;;) {
      unsigned action_start = p->redirects;
      shell_dep_error_t st = read_request(
          p->numbers != NULL, p->indexed_arrays, p->results, true, p->choices,
          p->io ? p : NULL, s, at, end, iterator, &request);
      if (st != SHELL_DEP_OK)
        return st;
      if (request.background && (depth || function || link != ACT_ALWAYS))
        return SHELL_DEP_EUNMODELED;
      if (!request.head.length) {
        if (action_start == p->redirects || request.background)
          return SHELL_DEP_EUNMODELED;
        if (p->count == ACT_OPS)
          return SHELL_DEP_ETRUNC;
        p->ops[p->count++] =
            (act_op_t){.kind = ACT_TRANSIENT, .site = request.site};
      } else
        st = emit_request(p, &request, ACT_ALWAYS, function);
      if (st != SHELL_DEP_OK)
        return st;
      if (action_start != p->redirects) {
        act_op_t *command = p->ops + p->count - 1;
        if ((command->kind != ACT_REQUEST && command->kind != ACT_CALL &&
             command->kind != ACT_BATCH && command->kind != ACT_OPTIONS &&
             command->kind != ACT_MASK && command->kind != ACT_PWD &&
             command->kind != ACT_CD && command->kind != ACT_TRANSIENT &&
             command->kind != ACT_PERSIST && command->kind != ACT_FIXED &&
             command->kind != ACT_PRINT_STREAM) ||
            command->override_path || command->environment_name.length)
          return SHELL_DEP_EUNMODELED;
        command->first_action = action_start;
        command->actions = p->redirects - action_start;
      }

      if (!request.pipe_next)
        break;
      p->ops[p->count - 1].pipe_both = request.merge;
      if (p->count - first_leaf >= SHELL_ACT_STAGES)
        return SHELL_DEP_ETRUNC;
      at = request.after;
    }
    if (p->count > first_leaf + 1u) {
      shell_dep_error_t grouped = act_pipe_group(p, first_leaf, link, negate);
      if (grouped != SHELL_DEP_OK)
        return grouped;
      negate = false;
    } else
      p->ops[first_leaf].incoming = link;
    if (negate) {
      act_op_t *item = &p->ops[p->count - 1u];
      if (item->background ||
          (item->kind != ACT_CALL && item->kind != ACT_REQUEST &&
           item->kind != ACT_BATCH && item->kind != ACT_OPTIONS &&
           item->kind != ACT_MASK && item->kind != ACT_PWD &&
           item->kind != ACT_CD && item->kind != ACT_TRANSIENT &&
           item->kind != ACT_PERSIST && item->kind != ACT_WAIT &&
           item->kind != ACT_FIXED && item->kind != ACT_SHADOW &&
           item->kind != ACT_PRINT_STREAM && item->kind != ACT_PRINT_SET &&
           item->kind != ACT_TEST && item->kind != ACT_GLOB_TEST &&
           item->kind != ACT_LET && item->kind != ACT_PIPE_QUERY &&
           item->kind != ACT_TRAP))
        return SHELL_DEP_EUNMODELED;
      item->negated = true;
    }
    link = request.next;
    at = newlines(s, request.after, end);
  }
  return link == ACT_ALWAYS ? SHELL_DEP_OK : SHELL_DEP_EUNMODELED;
}
static bool drain_reserved(const char *s, shell_source_span_t n,
                           shell_source_span_t owner);
static shell_dep_error_t
compile_profile(const shell_act_numbers_t *numbers,
                const shell_product_table_t *products, bool collecting,
                bool conditions, bool output, bool arrays, bool results,
                const shell_act_args_t *positionals, bool children, bool braces,
                bool extended, bool cases, bool pipes, bool choices,
                bool handoffs, const shell_act_io_t *io, const char *s,
                size_t length, act_program_t *out) {
  act_inventory_t inv;
  shell_dep_error_t st = inventory(children, braces, s, length, &inv);
  if (st != SHELL_DEP_OK)
    return st;
  act_program_t p = {.source = s,
                     .numbers = numbers,
                     .collecting = collecting,
                     .products = products,
                     .conditions = conditions,
                     .scalar_output = output,
                     .indexed_arrays = arrays,
                     .results = results,
                     .positionals = positionals,
                     .subshells = children,
                     .braces = braces,
                     .extended_loops = extended,
                     .case_dispatch = cases,
                     .foreground_pipes = pipes,
                     .handoffs = handoffs,
                     .choices = choices,
                     .io = io,
                     .definitions = inv.definitions,
                     .errexit = inv.errexit};
  for (unsigned j = 0; j < p.definitions; ++j) {
    const shell_loop_span_t *span = inv.spans + inv.functions[j];
    p.defs[j].name =
        (shell_source_span_t){(unsigned)span->name_start,
                              (unsigned)(span->name_end - span->name_start)};
  }
  for (unsigned j = 0; j < p.definitions; ++j) {
    const shell_loop_span_t *span = inv.spans + inv.functions[j];
    p.defs[j].begin = p.count;
    st = compile_list(&p, &inv, (unsigned)span->body_start,
                      (unsigned)span->body_end, true, (shell_source_span_t){0},
                      0);
    if (st != SHELL_DEP_OK)
      return st;
    p.defs[j].end = p.count;
  }
  p.entry = p.count;
  unsigned root = inv.root;
  if (inv.count && inv.spans[0].kind == SHELL_LOOP_BRACE &&
      length - root >= 6u && !memcmp(s + root, "coproc", 6)) {
    if (p.definitions)
      return SHELL_DEP_EUNMODELED;
    act_drain_header_t header;
    st = act_drain_header(s, root, (unsigned)length, inv.spans, &header);
    if (st != SHELL_DEP_OK)
      return st;
    st = emit_request(&p, &header.child, ACT_ALWAYS, false);
    if (st != SHELL_DEP_OK)
      return st;
    if (p.ops[0].handoff || p.ops[0].kind != ACT_REQUEST ||
        p.ops[0].override_path || p.ops[0].environment_name.length)
      return SHELL_DEP_EUNMODELED;
    p.ops[0].kind = ACT_DRAIN;
    p.ops[0].site = header.site;
    p.coprocess = header.name;
    p.uses_jobs = true;
    root = header.next;
  }
  if (root < length)
    st = compile_list(&p, &inv, root, (unsigned)length, false,
                      (shell_source_span_t){0}, 0);
  if (st == SHELL_DEP_OK && p.coprocess.length) {
    for (unsigned j = 1; j < p.count; ++j) {
      const act_op_t *item = p.ops + j;
      if (item->background ||
          ((item->kind == ACT_ASSIGN || item->kind == ACT_SAVE_JOB) &&
           drain_reserved(s, item->head, p.coprocess)))
        return SHELL_DEP_EUNMODELED;
    }
  }
  if (st == SHELL_DEP_OK)
    *out = p;
  return st;
}

shell_dep_error_t shell_act_analyze(const char *s, size_t length,
                                    const shell_act_entry_t *entry,
                                    shell_act_model_fn model, void *context,
                                    shell_act_report_t *out) {
  act_program_t p;
  shell_dep_error_t st = act_prepare(s, length, entry, &p);
  if (st != SHELL_DEP_OK)
    return st;
  return act_analyze(&p, model, context, out);
}

static unsigned active_count(uint32_t bits) {
  unsigned n = 0;
  while (bits) {
    ++n;
    bits &= bits - 1u;
  }
  return n;
}
shell_dep_error_t act_launch(act_jobs_t *jobs, shell_source_span_t site,
                             unsigned *token) {
  if (jobs->issued == ACT_JOBS)
    return SHELL_DEP_ETRUNC;
  unsigned index = jobs->issued++;
  jobs->sites[index] = site;
  jobs->live |= UINT32_C(1) << index;
  unsigned count = active_count(jobs->live);
  if (count > jobs->peak)
    jobs->peak = count;
  *token = index + 1u;
  return SHELL_DEP_OK;
}
shell_dep_error_t act_finish(act_jobs_t *jobs, unsigned token,
                             unsigned char raw) {
  if (!token || token > jobs->issued)
    return SHELL_DEP_EUNMODELED;
  unsigned index = token - 1u;
  uint32_t bit = UINT32_C(1) << index;
  if (!(jobs->live & bit) || (jobs->completed & bit))
    return SHELL_DEP_EUNMODELED;
  jobs->status[index] = raw;
  jobs->completed |= bit;
  return SHELL_DEP_OK;
}

shell_dep_error_t act_select_job(const act_jobs_t *jobs, const char *s,
                                 shell_source_span_t selector, unsigned *out) {
  unsigned token = jobs->issued;
  if (selector.length && act_drain_pid(jobs, s, selector)) {
    /* Bash can clear the named PID as soon as the coprocess finishes.
     * With an open writer our drain is still waiting for EOF. After the
     * last close require an earlier snapshot instead of guessing a PID. */
    if (!jobs->pipe.writers)
      return SHELL_DEP_EUNMODELED;
    token = jobs->pipe.child;
  } else if (selector.length) {
    const act_binding_t *b = act_lookup(jobs, s, selector);
    if (!b || b->kind != ACT_BIND_JOB)
      return SHELL_DEP_EUNMODELED;
    token = b->token;
  }
  if (!token || !(jobs->live & (UINT32_C(1) << (token - 1u))))
    return SHELL_DEP_EUNMODELED;
  *out = token;
  return SHELL_DEP_OK;
}
shell_dep_error_t act_save_job(act_jobs_t *jobs, const char *s,
                               shell_source_span_t name,
                               shell_source_span_t selector) {
  unsigned token;
  shell_dep_error_t st = act_select_job(jobs, s, selector, &token);
  if (st != SHELL_DEP_OK)
    return st;
  return act_store(
      jobs, s,
      (act_binding_t){.name = name, .kind = ACT_BIND_JOB, .token = token});
}

shell_dep_error_t act_wait_boundary(act_jobs_t *jobs, const char *s,
                                    const shell_source_span_t *selectors,
                                    unsigned count, act_completion_t *out) {
  if (count > ACT_JOBS)
    return SHELL_DEP_ETRUNC;
  uint32_t retired = 0;
  unsigned owner = 0;
  uint32_t drain =
      jobs->pipe.child ? UINT32_C(1) << (jobs->pipe.child - 1u) : 0u;
  unsigned char byte = 0;
  for (unsigned i = 0; i < count; ++i) {
    unsigned token;
    shell_dep_error_t st = act_select_job(jobs, s, selectors[i], &token);
    if (st != SHELL_DEP_OK)
      return st;
    uint32_t bit = UINT32_C(1) << (token - 1u);
    if (retired & bit)
      return SHELL_DEP_EUNMODELED;
    if (bit == drain && jobs->pipe.writers) {
      /* Only completed operands strictly before the blocked operand
       * can be retired. Nothing after it has a raw completion. */
      if (retired & ~jobs->completed)
        return SHELL_DEP_EUNMODELED;
      jobs->live &= ~retired;
      *out = (act_completion_t){.reason = ACT_BLOCKED};
      return SHELL_DEP_OK;
    }
    owner = token;
    retired |= bit;
    byte = bit == drain ? jobs->pipe.completion : jobs->status[token - 1u];
  }
  if (!count) {
    retired = jobs->live;
    if ((retired & drain) && jobs->pipe.writers) {
      *out = (act_completion_t){.reason = ACT_BLOCKED};
      return SHELL_DEP_OK;
    }
  }
  if (retired & ~(jobs->completed | drain))
    return SHELL_DEP_EUNMODELED;
  if (retired & drain) {
    jobs->status[jobs->pipe.child - 1u] = jobs->pipe.completion;
    jobs->completed |= drain;
  }
  jobs->live &= ~retired;
  *out = (act_completion_t){.byte = byte, .joined = owner};
  return SHELL_DEP_OK;
}
shell_dep_error_t act_join(act_jobs_t *jobs, const char *s,
                           const shell_source_span_t *selectors, unsigned count,
                           unsigned char *raw) {
  act_completion_t result;
  shell_dep_error_t st = act_wait_boundary(jobs, s, selectors, count, &result);
  if (st != SHELL_DEP_OK)
    return st;
  if (result.reason == ACT_BLOCKED)
    return SHELL_DEP_EUNMODELED;
  *raw = result.byte;
  return SHELL_DEP_OK;
}

const act_binding_t *act_lookup(const act_jobs_t *state, const char *s,
                                shell_source_span_t name) {
  for (unsigned n = state->bindings; n; --n)
    if (same(s, name, state->saved[n - 1u].name))
      return state->saved + n - 1u;
  return NULL;
}
shell_dep_error_t act_store(act_jobs_t *state, const char *s, act_binding_t b) {
  const act_binding_t *prior = act_lookup(state, s, b.name);
  /* Scope is a property of the destination, never the source of a copy. */
  if (prior) {
    if (prior->kind == ACT_BIND_ARRAY)
      return SHELL_DEP_EUNMODELED;
    b.scope = prior->scope;
    b.exported = prior->exported;
    state->saved[prior - state->saved] = b;
  } else {
    b.scope = 0;
    b.exported = false;
    if (state->bindings == ACT_OPS)
      return SHELL_DEP_ETRUNC;
    state->saved[state->bindings++] = b;
  }
  return SHELL_DEP_OK;
}

shell_dep_error_t act_expand_bound(const act_jobs_t *state, const char *s,
                                   const act_word_t *words, unsigned count,
                                   shell_act_args_t args,
                                   const shell_source_span_t *iterator,
                                   act_values_t *out) {
  if (count > SHELL_ACT_ARGS)
    return SHELL_DEP_ETRUNC;
  act_word_t plan[SHELL_ACT_ARGS];
  unsigned width = 0;
  for (unsigned k = 0; k < count; k++) {
    const act_word_t *w = words + k;
    if (w->role == ACT_PRODUCT) {
      const shell_product_t *site = state->products->items + w->index;
      for (unsigned j = 0; j < site->plan.count; ++j) {
        unsigned length = site->offsets[j + 1u] - site->offsets[j];
        if (!length)
          continue;
        if (width == SHELL_ACT_ARGS)
          return SHELL_DEP_ETRUNC;
        plan[width++] = (act_word_t){.bytes = {site->offsets[j], length}};
      }
      continue;
    }
    if (w->role == ACT_MATCH && w->limited) {
      if (!state->rematch.group[0].length)
        continue;
      if (w->length > SHELL_ACT_ARGS - width)
        return SHELL_DEP_ETRUNC;
      for (unsigned j = 0; j < w->length; j++)
        plan[width++] =
            (act_word_t){.bytes = state->rematch.group[(unsigned)w->index + j]};
      continue;
    }
    if (w->role == ACT_KEYS || w->role == ACT_VALUES) {
      act_window_t view;
      shell_dep_error_t st = act_array_window(state, s, *w, &view);
      if (st != SHELL_DEP_OK)
        return st;
      if (view.count > SHELL_ACT_ARGS - width)
        return SHELL_DEP_ETRUNC;
      for (unsigned j = 0; j < view.count; ++j)
        plan[width++] =
            (act_word_t){.bytes = w->role == ACT_KEYS ? view.cells[j].key
                                                      : view.cells[j].value};
      continue;
    }
    if (width == SHELL_ACT_ARGS)
      return SHELL_DEP_ETRUNC;
    unsigned i = width++;
    plan[i] = *w;
    if (w->role == ACT_MATCH) {
      plan[i] = (act_word_t){.bytes = act_match_value(state, w)};
      continue;
    }
    if (w->role == ACT_SCAN_INDEX) {
      if (!state->parser || !state->parser->indices.length)
        return SHELL_DEP_EUNMODELED;
      unsigned index = state->scanner.pos.index;
      unsigned start = index < 10 ? index - 1u : 9u + 2u * (index - 10u);
      plan[i] = (act_word_t){.bytes = {state->parser->indices.start + start,
                                       index < 10 ? 1u : 2u}};
      continue;
    }
    if (plan[i].role == ACT_CALC) {
      shell_source_span_t field;
      shell_dep_error_t st =
          act_number_field(state, args, plan[i].bytes, &field);
      if (st)
        return st;
      plan[i] = (act_word_t){.bytes = field};
      continue;
    }
    if (plan[i].role == ACT_CHOICE) {
      shell_dep_error_t st = act_choose(state, s, plan[i], args, &plan[i]);
      if (st != SHELL_DEP_OK)
        return st;
    }
    if (plan[i].role == ACT_ELEMENT) {
      shell_source_span_t field;
      const act_cell_t *origin;
      shell_dep_error_t st =
          act_project_cell(state, s, plan[i], args, &field, &origin);
      if (st)
        return st;
      plan[i] = (act_word_t){.bytes = field};
      continue;
    }
    if (plan[i].role != ACT_NAMED)
      continue;
    const act_binding_t *binding = act_lookup(state, s, plan[i].bytes);
    if (binding && binding->kind == ACT_BIND_UNSET && !binding->latent &&
        state->parser && same(s, plan[i].bytes, state->parser->optarg)) {
      plan[i] = (act_word_t){.bytes = {plan[i].bytes.start, 0}};
      continue;
    }
    if (!binding || binding->kind != ACT_BIND_BYTES)
      return SHELL_DEP_EUNMODELED;
    plan[i] = (act_word_t){.role = ACT_LITERAL, .bytes = binding->value};
  }
  return act_expand(plan, width, args, iterator, out);
}

shell_dep_error_t act_declare(act_jobs_t *state, const char *s,
                              act_binding_t binding, unsigned depth) {
  if (!depth)
    return SHELL_DEP_EUNMODELED;
  const act_binding_t *current = act_lookup(state, s, binding.name);
  if (current && current->scope == depth)
    return act_store(state, s, binding);
  if (state->bindings == ACT_OPS)
    return SHELL_DEP_ETRUNC;
  binding.scope = depth;
  binding.exported = current && current->exported;
  state->saved[state->bindings++] = binding;
  return SHELL_DEP_OK;
}
void act_unbind(act_jobs_t *state, unsigned depth) {
  for (unsigned j = 0; j < state->bindings && state->array_count; ++j) {
    act_binding_t *b = state->saved + j;
    if (b->scope == depth && b->kind == ACT_BIND_ARRAY) {
      act_array_release(state, b->token);
      b->kind = ACT_BIND_UNSET;
    }
  }
  unsigned keep = 0;
  for (unsigned i = 0; i < state->bindings; ++i)
    if (state->saved[i].scope != depth) {
      if (keep != i)
        state->saved[keep] = state->saved[i];
      ++keep;
    }
  state->bindings = keep;
}

static bool length_compare(size_t n, act_compare_t op, unsigned limit) {
  switch (op) {
  case ACT_LT:
    return n < limit;
  case ACT_LE:
    return n <= limit;
  case ACT_EQ:
    return n == limit;
  case ACT_NE:
    return n != limit;
  case ACT_GE:
    return n >= limit;
  case ACT_GT:
    return n > limit;
  }
  return false;
}
shell_dep_error_t act_length_test(const act_jobs_t *state, const char *s,
                                  const act_length_t *test, unsigned mode,
                                  unsigned char *raw) {
  const act_binding_t *b = act_lookup(state, s, test->name);
  if (b && b->kind == ACT_BIND_RESULT &&
      mode <= SHELL_DEP_ENTRY_CHARACTERS_UTF8) {
    act_subject_t scalar;
    act_status_subject(b->result.byte, &scalar);
    *raw = length_compare(scalar.length, test->op, test->limit) ? 0 : 1;
    return SHELL_DEP_OK;
  }
  if (!b || b->kind != ACT_BIND_BYTES || mode > SHELL_DEP_ENTRY_CHARACTERS_UTF8)
    return SHELL_DEP_EUNMODELED;
  return measured(s, b->value, test, mode, raw);
}
static shell_dep_error_t measured(const char *s, shell_source_span_t value,
                                  const act_length_t *test, unsigned mode,
                                  unsigned char *raw) {
  bool bytes = length_compare(value.length, test->op, test->limit);
  if (mode == SHELL_DEP_ENTRY_CHARACTERS_C_POSIX) {
    *raw = bytes ? 0 : 1;
    return SHELL_DEP_OK;
  }
  shell_scalar_character_bounds_t bounds;
  if (!shell_scalar_character_bounds(s + value.start, value.length, &bounds) ||
      !bounds.utf8_valid)
    return SHELL_DEP_EUNMODELED;
  bool chars = length_compare(bounds.lower, test->op, test->limit);
  if (mode == SHELL_DEP_ENTRY_CHARACTERS_EITHER && chars != bytes)
    return SHELL_DEP_EUNMODELED;
  *raw = chars ? 0 : 1;
  return SHELL_DEP_OK;
}

shell_dep_error_t act_prepare(const char *s, size_t n,
                              const shell_act_entry_t *entry,
                              act_program_t *out) {
  if (!entry->clean_entry || !entry->ordinary_bindings ||
      entry->character_mode > SHELL_DEP_ENTRY_CHARACTERS_UTF8)
    return SHELL_DEP_EUNMODELED;
  if (entry->positionals) {
    const shell_act_args_t *v = entry->positionals;
    if (v->count > SHELL_ACT_ARGS || entry->bank_size > 65536u)
      return SHELL_DEP_ETRUNC;
    if (n > entry->bank_size)
      return SHELL_DEP_EUNMODELED;
    for (unsigned j = 0; j < v->count; ++j) {
      shell_source_span_t f = v->fields[j];
      if (f.start > entry->bank_size || f.length > entry->bank_size - f.start ||
          memchr(s + f.start, 0, f.length))
        return SHELL_DEP_EUNMODELED;
    }
  }
  if (entry->counter_array.length) {
    shell_source_span_t x = entry->counter_array;
    if (!entry->numbers || !entry->indexed_arrays ||
        x.start > entry->bank_size || x.length > entry->bank_size - x.start ||
        !act_array_name(s, x))
      return SHELL_DEP_EUNMODELED;
  }
  if (entry->counter_name.length) {
    shell_source_span_t x = entry->counter_name;
    if (!entry->numbers || x.start > entry->bank_size ||
        x.length > entry->bank_size - x.start || !identifier(s, x) ||
        !shell_builtin_plain_scalar_name(s + x.start, x.length))
      return SHELL_DEP_EUNMODELED;
  }
  if (entry->numbers &&
      (entry->numbers->base < n ||
       entry->numbers->used >
           (entry->products ? entry->products->base : entry->bank_size)))
    return SHELL_DEP_EUNMODELED;
  if (entry->products &&
      (entry->products->base < n || entry->products->used != entry->bank_size))
    return SHELL_DEP_EUNMODELED;
  shell_dep_error_t st = compile_profile(
      entry->numbers, entry->products, false, entry->conditions,
      entry->scalar_output, entry->indexed_arrays, entry->saved_results,
      entry->positionals, entry->subshells, entry->brace_groups,
      entry->extended_loops, entry->case_dispatch, entry->foreground_pipes,
      entry->parameter_choices, entry->handoffs, entry->io, s, n, out);
  if (st != SHELL_DEP_OK)
    return st;
  out->descent = entry->descent;
  out->counter_array = entry->counter_array;
  out->counter_name = entry->counter_name;
  out->bank_size = entry->bank_size > n ? entry->bank_size : n;
  if (out->scalar_output && out->bank_size > 65536u)
    return SHELL_DEP_ETRUNC;
  if (entry->initial_count) {
    if (n > entry->bank_size || out->coprocess.length)
      return SHELL_DEP_EUNMODELED;
    st = act_initial_check(s, entry->bank_size, entry->initial,
                           entry->initial_count);
    if (st != SHELL_DEP_OK)
      return st;
    out->initial = entry->initial;
    out->initial_count = entry->initial_count;
  }
  if (out->has_children && (out->uses_jobs || out->uses_exit))
    return SHELL_DEP_EUNMODELED;
  if (out->uses_read) {
    if (!entry->file_count || n > entry->bank_size || out->coprocess.length)
      return SHELL_DEP_EUNMODELED;
    st = act_bank_check(s, entry->bank_size, entry->files, entry->file_count);
    if (st != SHELL_DEP_OK)
      return st;
    st = act_bank_compile(out, entry->files, entry->file_count);
    if (st != SHELL_DEP_OK)
      return st;
  }
  if (out->has_children && (out->uses_jobs || out->uses_exit))
    return SHELL_DEP_EUNMODELED;
  if (out->needs_keys) {
    shell_source_span_t index = entry->array_indices;
    if (index.start > entry->bank_size ||
        index.length > entry->bank_size - index.start ||
        !spelling(s, index, "0123456789101112131415") ||
        (entry->products && index.start + index.length > entry->products->base))
      return SHELL_DEP_EUNMODELED;
    out->array_indices = index;
  }
  if (out->uses_patterns) {
    if (!entry->directory || entry->bank_size < n ||
        entry->character_mode != SHELL_DEP_ENTRY_CHARACTERS_C_POSIX ||
        out->uses_locale || (entry->glob_options & ~15u))
      return SHELL_DEP_EUNMODELED;
    st = act_directory_check(s, entry->bank_size, entry->directory);
    if (st != SHELL_DEP_OK)
      return st;
    out->directory = entry->directory;
    out->options = entry->glob_options;
    out->single_input = !memchr(s, '\n', n);
  }
  if (entry->io && entry->io->inputs) {
    shell_source_span_t implicit = entry->io->inputs->mapfile;
    if (implicit.length && (implicit.start > out->bank_size ||
                            implicit.length > out->bank_size - implicit.start ||
                            !spelling(s, implicit, "MAPFILE")))
      return SHELL_DEP_EUNMODELED;
    shell_source_span_t index = entry->io->inputs->array_indices;
    if (index.length && (index.start > out->bank_size ||
                         index.length > out->bank_size - index.start ||
                         !spelling(s, index, "0123456789101112131415")))
      return SHELL_DEP_EUNMODELED;
    shell_source_span_t reply = entry->io->inputs->reply;
    if (reply.length && (reply.start > out->bank_size ||
                         reply.length > out->bank_size - reply.start ||
                         !spelling(s, reply, "REPLY")))
      return SHELL_DEP_EUNMODELED;
    if (out->uses_jobs || out->foreground_pipes)
      return SHELL_DEP_EUNMODELED;
    if (out->bank_size > SHELL_RECORD_INPUT_LIMIT ||
        entry->io->inputs->count > SHELL_ACT_FILES)
      return SHELL_DEP_ETRUNC;
  }
  if (entry->io &&
      (out->uses_exit || out->coprocess.length ||
       ((entry->io->read_mask | entry->io->write_mask) & 7u) != 7u))
    return SHELL_DEP_EUNMODELED;
  if (entry->exit_pool_count > 256u)
    return SHELL_DEP_ETRUNC;
  for (unsigned j = 0; j < entry->exit_pool_count; ++j) {
    shell_source_span_t x = entry->exit_pool[j];
    size_t bound = entry->products ? entry->products->base : entry->bank_size;
    if (x.length > ACT_CASE_BYTES)
      return SHELL_DEP_ETRUNC;
    if (x.start < n || x.start > bound || x.length > bound - x.start ||
        memchr(s + x.start, 0, x.length))
      return SHELL_DEP_EUNMODELED;
    if (j) {
      shell_source_span_t prev = entry->exit_pool[j - 1];
      if (exit_compare(s + prev.start, prev.length, s + x.start, x.length) >= 0)
        return SHELL_DEP_EUNMODELED;
    }
  }
  out->exit_pool = entry->exit_pool;
  out->exit_pool_count = entry->exit_pool_count;
  if (out->uses_exit && !entry->exit_actions)
    return SHELL_DEP_EUNMODELED;
  if (out->coprocess.length && !entry->fixed_drain)
    return SHELL_DEP_EUNMODELED;
  if (out->uses_locale && !entry->mutable_locale)
    return SHELL_DEP_EUNMODELED;
  if (out->indexed_arrays && out->uses_jobs)
    return SHELL_DEP_EUNMODELED;
  if (out->scalar_output && (out->coprocess.length || out->uses_patterns))
    return SHELL_DEP_EUNMODELED;
  if (out->uses_next && (!entry->next_jobs || out->coprocess.length))
    return SHELL_DEP_EUNMODELED;
  if (out->uses_jobs && !entry->fixed_jobs)
    return SHELL_DEP_EUNMODELED;
  if (entry->foreground_pipes && (!entry->io || out->uses_jobs))
    return SHELL_DEP_EUNMODELED;
  out->pipefail = entry->foreground_pipes && entry->pipefail;
  out->image_outcomes = entry->image_outcomes;
  out->image_context = entry->image_context;
  if (out->uses_mask && !entry->track_mask)
    return SHELL_DEP_EUNMODELED;
  if (out->uses_matches && !entry->decimal_matches)
    return SHELL_DEP_EUNMODELED;
  if (out->uses_parser && !entry->parser)
    return SHELL_DEP_EUNMODELED;
  if (entry->parser) {
    const shell_act_parser_t *q = entry->parser;
    if (q->indices.length &&
        (q->indices.start > entry->bank_size ||
         q->indices.length > entry->bank_size - q->indices.start ||
         !spelling(s, q->indices, "1234567891011121314151617")))
      return SHELL_DEP_EUNMODELED;
    if (entry->bank_size < n || entry->bank_size > 65536u ||
        q->optarg.start > entry->bank_size ||
        q->optarg.length > entry->bank_size - q->optarg.start ||
        !spelling(s, q->optarg, "OPTARG") ||
        q->question.start >= entry->bank_size || q->question.length != 1 ||
        s[q->question.start] != '?')
      return SHELL_DEP_EUNMODELED;
    out->parser = q;
  }
  if (entry->track_mask) {
    if (entry->initial_mask > 0777u)
      return SHELL_DEP_EUNMODELED;
    if (entry->spelling_count > 512u ||
        (entry->spelling_count && out->bank_size > 65536u))
      return SHELL_DEP_ETRUNC;
    for (unsigned j = 0; j < entry->spelling_count; j++) {
      shell_source_span_t word = entry->mask_spellings[j];
      if (word.start > out->bank_size ||
          word.length > out->bank_size - word.start)
        return SHELL_DEP_EUNMODELED;
    }
    out->mask_spellings = entry->mask_spellings;
    out->spelling_count = entry->spelling_count;
    out->entry_mask = entry->initial_mask + 1u;
  }
  if (out->uses_cd) {
    if (!entry->location || !entry->location->change || out->uses_patterns ||
        out->coprocess.length)
      return SHELL_DEP_EUNMODELED;
    for (unsigned j = 0; j < out->initial_count; j++) {
      shell_source_span_t name = out->initial[j].name;
      if (spelling(s, name, "CDPATH") ||
          ((spelling(s, name, "PWD") || spelling(s, name, "OLDPWD")) &&
           out->initial[j].absent))
        return SHELL_DEP_EUNMODELED;
    }
  }
  if (entry->location) {
    if (out->bank_size > 65536u)
      return SHELL_DEP_ETRUNC;
    if (!act_directory_name(s, out->bank_size, entry->location->cwd))
      return SHELL_DEP_EUNMODELED;
    out->location = entry->location;
  }
  out->search = entry->search;
  out->case_probe_limit = entry->case_probe_limit;
  out->character_mode = entry->character_mode;
  return SHELL_DEP_OK;
}

bool act_action_decode(const char *s, shell_source_span_t word,
                       act_action_t *out) {
  if (word.length < 5u)
    return false;
  unsigned begin = word.start + 1u, end = word.start + word.length - 1u;
  char quote = s[word.start];
  if ((quote != '\'' && quote != '"') || s[end] != quote)
    return false;
  unsigned at = begin;
  while (at < end && s[at] != ' ' && s[at] != '\t')
    ++at;
  shell_source_span_t command = {begin, at - begin};
  if (!atom(s, command) ||
      shell_source_word_is_builtin(s + command.start, command.length) ||
      spelling(s, command, "time") || spelling(s, command, "coproc"))
    return false;
  unsigned arg = blanks(s, at, end);
  if (arg == end)
    return false;
  bool capture = quote == '"';
  if (capture && s[arg] != '$')
    return false;
  shell_source_span_t name;
  if (!job_ref(s, (shell_source_span_t){arg, end - arg}, capture, &name) ||
      !name.length)
    return false;
  *out = (act_action_t){.kind = capture ? ACT_EXIT_CAPTURE : ACT_EXIT_LOOKUP,
                        .command = command,
                        .name = name,
                        .site = word};
  return true;
}

shell_dep_error_t act_register(const act_jobs_t *state, const char *s,
                               const act_action_t *action,
                               act_registration_t *out) {
  act_registration_t next = {.action = *action};
  if (action->kind == ACT_EXIT_CAPTURE || action->kind == ACT_EXIT_LOOKUP) {
    const act_binding_t *b = act_lookup(state, s, action->name);
    if (b && b->kind == ACT_BIND_BYTES) {
      next.known = true;
      next.registered = b->value;
      next.match = b->match;
      next.row = b->row;
      next.supplier = b->supplier;
      next.origin = b->origin;
    }
    /* An early expansion becomes source on the second parse. Require
     * an inert atom or a complete protected field with intact quotes.
     * Quoted late values are already data. */
    if (action->kind == ACT_EXIT_CAPTURE &&
        (!next.known ||
         (action->protected_value ? memchr(s + next.registered.start, 39,
                                           next.registered.length) != NULL
                                  : !atom(s, next.registered))))
      return SHELL_DEP_EUNMODELED;
  }
  *out = next;
  return SHELL_DEP_OK;
}
shell_dep_error_t act_exit_field(const act_jobs_t *state, const char *s,
                                 const act_registration_t *reg,
                                 shell_source_span_t *out) {
  if (reg->action.kind == ACT_EXIT_CAPTURE) {
    *out = reg->registered;
    return SHELL_DEP_OK;
  }
  if (reg->action.kind != ACT_EXIT_LOOKUP)
    return SHELL_DEP_EUNMODELED;
  const act_binding_t *b = act_lookup(state, s, reg->action.name);
  if (!b || b->kind != ACT_BIND_BYTES)
    return SHELL_DEP_EUNMODELED;
  *out = b->value;
  return SHELL_DEP_OK;
}

static bool writer_live(const act_jobs_t *state, unsigned token) {
  return token && token <= state->pipe.issued &&
         (state->pipe.writers & (UINT32_C(1) << (token - 1u)));
}
shell_dep_error_t act_writer_bind(act_jobs_t *state, const char *s,
                                  shell_source_span_t name, unsigned token) {
  if (!writer_live(state, token))
    return SHELL_DEP_EUNMODELED;
  return act_store(
      state, s,
      (act_binding_t){.name = name, .kind = ACT_BIND_WRITER, .token = token});
}
shell_dep_error_t act_writer_select(const act_jobs_t *state, const char *s,
                                    shell_source_span_t name, unsigned *token) {
  const act_binding_t *b = act_lookup(state, s, name);
  if (!b || b->kind != ACT_BIND_WRITER || !writer_live(state, b->token))
    return SHELL_DEP_EUNMODELED;
  *token = b->token;
  return SHELL_DEP_OK;
}

shell_dep_error_t act_writer_duplicate(act_jobs_t *state, const char *s,
                                       shell_source_span_t dst,
                                       shell_source_span_t src, bool move) {
  unsigned token;
  shell_dep_error_t st = act_writer_select(state, s, src, &token);
  if (st != SHELL_DEP_OK)
    return st;
  /* A numeric target replaces an existing fd. A named destination
   * allocates a fresh fd even when replacing a prior variable value. */
  unsigned replaced = 0;
  if (dst.length == 1 && shell_ascii_digit((unsigned char)s[dst.start])) {
    if (same(s, dst, src))
      return move ? SHELL_DEP_EUNMODELED : SHELL_DEP_OK;
    const act_binding_t *b = act_lookup(state, s, dst);
    if (b && b->kind == ACT_BIND_WRITER && writer_live(state, b->token))
      replaced = b->token;
  }
  if (state->pipe.issued == 32u)
    return SHELL_DEP_ETRUNC;
  unsigned next = state->pipe.issued + 1u;
  st = act_store(
      state, s,
      (act_binding_t){.name = dst, .kind = ACT_BIND_WRITER, .token = next});
  if (st != SHELL_DEP_OK)
    return st;
  if (replaced)
    state->pipe.writers &= ~(UINT32_C(1) << (replaced - 1u));
  state->pipe.issued = next;
  state->pipe.writers |= UINT32_C(1) << (next - 1u);
  if (move)
    state->pipe.writers &= ~(UINT32_C(1) << (token - 1u));
  return SHELL_DEP_OK;
}
shell_dep_error_t act_writer_close(act_jobs_t *state, const char *s,
                                   shell_source_span_t name) {
  unsigned token;
  shell_dep_error_t st = act_writer_select(state, s, name, &token);
  if (st != SHELL_DEP_OK)
    return st;
  state->pipe.writers &= ~(UINT32_C(1) << (token - 1u));
  return SHELL_DEP_OK;
}

shell_dep_error_t act_drain_start(act_jobs_t *state, shell_source_span_t name,
                                  shell_source_span_t site,
                                  unsigned char after_eof) {
  if (state->pipe.child)
    return SHELL_DEP_EUNMODELED;
  unsigned token;
  shell_dep_error_t st = act_launch(state, site, &token);
  if (st != SHELL_DEP_OK)
    return st;
  state->pipe.child = token;
  state->pipe.name = name;
  state->pipe.writers = 1;
  state->pipe.issued = 1;
  state->pipe.completion = after_eof;
  return SHELL_DEP_OK;
}
bool act_drain_pid(const act_jobs_t *state, const char *s,
                   shell_source_span_t name) {
  shell_source_span_t base = state->pipe.name;
  return state->pipe.child && name.length == base.length + 4u &&
         !memcmp(s + name.start, s + base.start, base.length) &&
         !memcmp(s + name.start + base.length, "_PID", 4u);
}
shell_dep_error_t act_drain_capture(act_jobs_t *state, const char *s,
                                    shell_source_span_t name,
                                    shell_source_span_t pid) {
  if (!act_drain_pid(state, s, pid) || !state->pipe.writers)
    return SHELL_DEP_EUNMODELED;
  return act_store(state, s,
                   (act_binding_t){.name = name,
                                   .kind = ACT_BIND_JOB,
                                   .token = state->pipe.child});
}

static bool scalar_name(const char *s, shell_source_span_t n) {
  return identifier(s, n) &&
         shell_builtin_plain_scalar_name(s + n.start, n.length);
}
shell_dep_error_t act_drain_header(const char *s, unsigned start, unsigned end,
                                   const shell_loop_span_t *b,
                                   act_drain_header_t *out) {
  if (b->kind != SHELL_LOOP_BRACE || b->start < start + 9u || b->end > end ||
      memcmp(s + start, "coproc", 6) || b->body_start != b->start + 1u ||
      b->body_end + 1u != b->end)
    return SHELL_DEP_EUNMODELED;
  unsigned name = blanks(s, start + 6u, (unsigned)b->start), at = name;
  if (name == start + 6u)
    return SHELL_DEP_EUNMODELED;
  while (at < b->start && s[at] != ' ' && s[at] != '\t')
    ++at;
  act_drain_header_t h = {.name = {name, at - name},
                          .site = {start, (unsigned)b->end - start}};
  if (at == b->start || blanks(s, at, (unsigned)b->start) != b->start ||
      !scalar_name(s, h.name))
    return SHELL_DEP_EUNMODELED;
  shell_dep_error_t st = act_request(
      s, newlines(s, (unsigned)b->body_start, (unsigned)b->body_end),
      (unsigned)b->body_end, (shell_source_span_t){0}, &h.child);
  if (st != SHELL_DEP_OK)
    return st;
  if (h.child.background || h.child.save || h.child.assign || h.child.local ||
      h.child.next != ACT_ALWAYS ||
      newlines(s, h.child.after, (unsigned)b->body_end) != b->body_end ||
      shell_source_word_is_builtin(s + h.child.head.start,
                                   h.child.head.length) ||
      spelling(s, h.child.head, "coproc") || spelling(s, h.child.head, "time"))
    return SHELL_DEP_EUNMODELED;
  for (unsigned j = 0; j < h.child.count; ++j)
    if (h.child.words[j].role != ACT_LITERAL)
      return SHELL_DEP_EUNMODELED;
  act_request_t tail;
  st = connector(s, (unsigned)b->end, end, &tail);
  if (st != SHELL_DEP_OK || tail.next != ACT_ALWAYS || tail.background)
    return SHELL_DEP_EUNMODELED;
  h.next = newlines(s, tail.after, end);
  *out = h;
  return SHELL_DEP_OK;
}

static bool drain_reserved(const char *s, shell_source_span_t n,
                           shell_source_span_t owner) {
  return same(s, n, owner) ||
         (n.length == owner.length + 4u &&
          !memcmp(s + n.start, s + owner.start, owner.length) &&
          !memcmp(s + n.start + owner.length, "_PID", 4u));
}
shell_dep_error_t act_writer_statement(const char *s, unsigned start,
                                       unsigned end, shell_source_span_t owner,
                                       act_op_t *out, unsigned *after) {
  if (start >= end)
    return SHELL_DEP_EUNMODELED;
  bool close = end - start >= 5 && !memcmp(s + start, "exec", 4) &&
               (s[start + 4] == ' ' || s[start + 4] == '\t');
  unsigned begin = start;
  bool fixed = false;
  if (close) {
    begin = blanks(s, start + 4u, end);
    fixed = begin < end && s[begin] >= '3' && s[begin] <= '9';
    if (!fixed && (begin == end || s[begin++] != '{'))
      return SHELL_DEP_EUNMODELED;
  }
  unsigned i = begin;
  while (i < end && (shell_ascii_alnum((unsigned char)s[i]) || s[i] == '_'))
    ++i;
  shell_source_span_t name = {begin, i - begin};
  if ((fixed ? name.length != 1u : !scalar_name(s, name)) ||
      drain_reserved(s, name, owner))
    return SHELL_DEP_EUNMODELED;
  act_kind_t kind = ACT_WRITER;
  shell_source_span_t from = {0};
  if (close) {
    unsigned op = fixed ? 2u : 3u;
    if (end - i <= op || memcmp(s + i, fixed ? ">&" : "}>&", op))
      return SHELL_DEP_EUNMODELED;
    i += op;
    if (s[i] == '-') {
      ++i;
      kind = ACT_CLOSE_WRITER;
    } else {
      if (s[i] >= '3' && s[i] <= '9') {
        from = (shell_source_span_t){i, 1};
        ++i;
      } else {
        if (s[i] != '"')
          return SHELL_DEP_EUNMODELED;
        unsigned q = i++;
        while (i < end && s[i] != '"')
          ++i;
        if (i == end)
          return SHELL_DEP_EUNMODELED;
        ++i;
        if (!job_ref(s, (shell_source_span_t){q, i - q}, false, &from) ||
            !from.length || drain_reserved(s, from, owner))
          return SHELL_DEP_EUNMODELED;
      }
      kind = ACT_DUP_WRITER;
      if (i < end && s[i] == '-') {
        ++i;
        kind = ACT_MOVE_WRITER;
      }
    }
  } else {
    if (end - i < 7u + owner.length || memcmp(s + i, "=${", 3u) ||
        memcmp(s + i + 3u, s + owner.start, owner.length) ||
        memcmp(s + i + 3u + owner.length, "[1]}", 4u))
      return SHELL_DEP_EUNMODELED;
    i += 7u + owner.length;
  }
  act_request_t tail;
  shell_dep_error_t st = connector(s, i, end, &tail);
  if (st != SHELL_DEP_OK || tail.background || tail.next != ACT_ALWAYS)
    return SHELL_DEP_EUNMODELED;
  *out = (act_op_t){.kind = kind,
                    .descriptor_source = from,
                    .site = {start, i - start},
                    .head = name};
  *after = tail.after;
  return SHELL_DEP_OK;
}

shell_dep_error_t act_read_index(const char *s, shell_source_span_t path,
                                 const shell_act_file_t *files, unsigned count,
                                 unsigned *out) {
  if (count > ACT_FILES)
    return SHELL_DEP_ETRUNC;
  if (!path.length || s[path.start] != '/')
    return SHELL_DEP_EUNMODELED;
  unsigned found = count;
  for (unsigned j = 0; j < count; ++j) {
    const shell_act_file_t *f = files + j;
    if (!same(s, path, f->path))
      continue;
    if (found != count || !f->object || !f->version)
      return SHELL_DEP_EUNMODELED;
    found = j;
  }
  if (found == count)
    return SHELL_DEP_EUNMODELED;
  *out = found;
  return SHELL_DEP_OK;
}

shell_dep_error_t act_bank_check(const char *s, size_t size,
                                 const shell_act_file_t *files,
                                 unsigned count) {
  if (size > 65536u || count > ACT_FILES)
    return SHELL_DEP_ETRUNC;
  for (unsigned j = 0; j < count; ++j) {
    const shell_act_file_t *f = files + j;
    if (f->path.start > size || f->path.length > size - f->path.start ||
        f->body.start > size || f->body.length > size - f->body.start ||
        memchr(s + f->body.start, 0, f->body.length) ||
        memchr(s + f->path.start, 0, f->path.length))
      return SHELL_DEP_EUNMODELED;
    for (unsigned k = 0; k < j; ++k)
      if (f->object == files[k].object &&
          (f->version != files[k].version || !same(s, f->body, files[k].body)))
        return SHELL_DEP_EUNMODELED;
  }
  return SHELL_DEP_OK;
}

shell_dep_error_t act_bank_compile(act_program_t *p,
                                   const shell_act_file_t *files,
                                   unsigned count) {
  p->files = files;
  p->file_count = count;
  p->root_end = p->count;
  for (unsigned j = 0; j < count; ++j) {
    shell_source_span_t b = files[j].body;
    act_inventory_t inv;
    shell_dep_error_t st =
        inventory(p->subshells, p->braces, p->source + b.start, b.length, &inv);
    if (st != SHELL_DEP_OK)
      return st;
    for (size_t k = 0; k < inv.count; ++k) {
      shell_loop_span_t *span = inv.spans + k;
      if (span->kind == SHELL_LOOP_CASE || span->kind == SHELL_LOOP_CASE_ARM) {
        if (!p->case_dispatch)
          return SHELL_DEP_EUNMODELED;
        span->words_start += b.start;
        span->words_end += b.start;
      } else if (span->kind == SHELL_LOOP_FOR_LIST) {
        span->name_start += b.start;
        span->name_end += b.start;
        if (span->words_start) {
          span->words_start += b.start;
          span->words_end += b.start;
        }
      } else if (span->kind != SHELL_LOOP_CHILD &&
                 span->kind != SHELL_LOOP_BRACE &&
                 span->kind != SHELL_LOOP_IF &&
                 span->kind != SHELL_LOOP_WHILE &&
                 span->kind != SHELL_LOOP_UNTIL)
        return SHELL_DEP_EUNMODELED;
      span->start += b.start;
      span->end += b.start;
      span->body_start += b.start;
      span->body_end += b.start;
      span->guard_start += b.start;
      span->guard_end += b.start;
      if (span->else_start) {
        span->else_start += b.start;
        span->else_end += b.start;
      }
    }
    if (inv.errexit)
      return SHELL_DEP_EUNMODELED;
    p->ranges[j].begin = p->count;
    st = compile_list(p, &inv, b.start + inv.root, b.start + b.length, true,
                      (shell_source_span_t){0}, 0);
    if (st != SHELL_DEP_OK)
      return st;

    p->ranges[j].end = p->count;
  }
  return SHELL_DEP_OK;
}

const shell_act_candidate_t *act_candidate(const shell_act_search_t *search,
                                           const char *name, size_t n) {
  size_t lo = 0, hi = search->count;
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2;
    const shell_act_candidate_t *f = search->candidates + mid;
    int cmp = memcmp(name, f->name, n < f->length ? n : f->length);
    if (!cmp && n == f->length)
      return f;
    if (cmp < 0 || (!cmp && n < f->length))
      hi = mid;
    else
      lo = mid + 1;
  }
  return NULL;
}

shell_dep_error_t act_resolve(const shell_act_search_t *search,
                              const char *head, size_t n, uint64_t *out) {
  char key[4096];
  if (n > sizeof key)
    return SHELL_DEP_ETRUNC;
  if (memchr(head, '/', n)) {
    if (head[0] != '/') {
      size_t d = search->directory_length;
      if (!d || d >= sizeof key || n > sizeof key - d - 1)
        return SHELL_DEP_EUNMODELED;
      for (size_t i = 0, j = 0; i <= n; ++i) {
        if (i != n && head[i] != '/')
          continue;
        if (i == j || (i == j + 1 && head[j] == '.') ||
            (i == j + 2 && head[j] == '.' && head[j + 1] == '.'))
          return SHELL_DEP_EUNMODELED;
        j = i + 1;
      }
      memcpy(key, search->directory, d);
      if (d != 1)
        key[d++] = '/';
      memcpy(key + d, head, n);
      head = key;
      n += d;
    }
    const shell_act_candidate_t *f = act_candidate(search, head, n);
    if (!f || !f->identity)
      return SHELL_DEP_EUNMODELED;
    *out = f->identity;
    return SHELL_DEP_OK;
  }
  if (search->length > sizeof key)
    return SHELL_DEP_ETRUNC;
  size_t at = 0;
  while (at < search->length) {
    const char *dir = search->path + at;
    size_t end = at;
    while (end < search->length && search->path[end] != ':')
      ++end;
    size_t m = end - at;
    at = end + 1;
    if (!m || *dir != '/')
      return SHELL_DEP_EUNMODELED;
    if (m + n + 1 > sizeof key)
      return SHELL_DEP_ETRUNC;
    memcpy(key, dir, m);
    if (key[m - 1] != '/')
      key[m++] = '/';
    memcpy(key + m, head, n);
    const shell_act_candidate_t *f = act_candidate(search, key, m + n);
    if (!f)
      return SHELL_DEP_EUNMODELED;
    if (f->identity) {
      *out = f->identity;
      return SHELL_DEP_OK;
    }
  }
  return SHELL_DEP_EUNMODELED;
}

shell_dep_error_t act_initial_check(const char *s, size_t size,
                                    const shell_act_initial_t *seed,
                                    unsigned count) {
  if (size > 65536u || count > ACT_OPS)
    return SHELL_DEP_ETRUNC;
  for (unsigned j = 0; j < count; ++j) {
    shell_source_span_t n = seed[j].name, v = seed[j].value;
    if (n.start > size || n.length > size - n.start || !scalar_name(s, n) ||
        spelling(s, n, "LC_ALL") || spelling(s, n, "PATH"))
      return SHELL_DEP_EUNMODELED;
    if (!seed[j].absent && (v.start > size || v.length > size - v.start ||
                            memchr(s + v.start, 0, v.length)))
      return SHELL_DEP_EUNMODELED;
    for (unsigned k = 0; k < j; ++k)
      if (same(s, n, seed[k].name))
        return SHELL_DEP_EUNMODELED;
  }
  return SHELL_DEP_OK;
}

shell_dep_error_t shell_act_environment(const shell_act_request_t *r,
                                        const char *name, size_t length,
                                        bool *present,
                                        shell_source_span_t *value) {
  if (!r->environment)
    return SHELL_DEP_EUNMODELED;
  const act_machine_t *m = r->environment->machine;
  if (r->empty_environment) {
    *present = false;
    return SHELL_DEP_OK;
  }
  if (length && m->prefix_name.length == length &&
      !memcmp(name, r->source + m->prefix_name.start, length)) {
    *present = true;
    *value = m->prefix_value;
    return SHELL_DEP_OK;
  }
  for (unsigned j = 0; j < m->program->initial_count; ++j) {
    shell_source_span_t n = m->program->initial[j].name;
    if (n.length != length || memcmp(r->source + n.start, name, length))
      continue;
    /* The shell reads the innermost binding; Bash builds the exported
     * environment from visible exported candidates. Removing a local's
     * export attribute can expose a still-exported outer binding. */
    const act_binding_t *b = NULL;
    for (unsigned k = m->jobs.bindings; k; --k) {
      const act_binding_t *candidate = m->jobs.saved + k - 1u;
      if (candidate->exported &&
          !(candidate->scope && candidate->kind == ACT_BIND_UNSET) &&
          same(r->source, n, candidate->name)) {
        b = candidate;
        break;
      }
    }
    if (!b || b->kind == ACT_BIND_UNSET) {
      *present = false;
      return SHELL_DEP_OK;
    }
    if (b->kind != ACT_BIND_BYTES)
      return SHELL_DEP_EUNMODELED;
    *value = b->value;
    *present = true;
    return SHELL_DEP_OK;
  }
  return SHELL_DEP_EUNMODELED;
}

shell_dep_error_t act_export(act_jobs_t *state, const char *s,
                             shell_source_span_t name, bool enabled) {
  const act_binding_t *b = act_lookup(state, s, name);
  if (b) {
    if (b->kind == ACT_BIND_ARRAY)
      return SHELL_DEP_EUNMODELED;
    state->saved[b - state->saved].exported = enabled;
    return SHELL_DEP_OK;
  }
  if (!enabled)
    return SHELL_DEP_OK;
  if (state->bindings == ACT_OPS)
    return SHELL_DEP_ETRUNC;
  state->saved[state->bindings++] = (act_binding_t){
      .name = name, .kind = ACT_BIND_UNSET, .exported = true, .latent = true};
  return SHELL_DEP_OK;
}

shell_dep_error_t act_list_words(act_program_t *p, unsigned at, unsigned end,
                                 bool positional, act_op_t *owner) {
  const char *s = p->source;
  unsigned count = 0;
  at = blanks(s, at, end);
  while (at < end) {
    size_t after;
    if (!shell_source_skip_shell_word(s, end, at, &after) || after <= at ||
        after > end)
      return SHELL_DEP_EUNMODELED;
    if (count == SHELL_ACT_ARGS || count == ACT_WORDS - p->used)
      return SHELL_DEP_ETRUNC;
    shell_source_span_t word = {at, (unsigned)after - at};
    act_word_t *w = p->words + p->used + count;
    if (p->numbers && act_window_word(s, word, w)) {
      if (w->other == ACT_VALUES ? !p->indexed_arrays : !positional)
        return SHELL_DEP_EUNMODELED;
      /* One snapshot before the first assignment to the loop variable. */
    } else if (p->numbers && number_word(s, word, false, w)) {
    } else if (act_match_word(s, word, true, w))
      p->uses_matches = true;
    else if (!(p->indexed_arrays && act_array_word(s, word, w)) &&
             !act_operand(s, word, (shell_source_span_t){0}, w) &&
             !(p->choices && act_choice_decode(s, word, w))) {
      const shell_product_t *product =
          p->products ? shell_product_site(p->products, word) : NULL;
      if (p->collecting && memchr(s + word.start, '{', word.length))
        *w = (act_word_t){.role = ACT_PRODUCT, .bytes = word};
      else if (product) {
        *w = (act_word_t){.role = ACT_PRODUCT,
                          .bytes = word,
                          .index = (int)(product - p->products->items)};
      } else {
        if (!act_pattern_word(s, word))
          return SHELL_DEP_EUNMODELED;
        *w = (act_word_t){.role = ACT_PATHNAME, .bytes = word};
      }
    }
    if (!positional && (w->role == ACT_INDEX || w->role == ACT_VECTOR ||
                        (w->role == ACT_ELEMENT && w->other == ACT_INDEX)))
      return SHELL_DEP_EUNMODELED;
    ++count;
    at = blanks(s, (unsigned)after, end);
    if (at < end && at == after)
      return SHELL_DEP_EUNMODELED;
  }
  for (unsigned j = 0; j < count; ++j)
    if (p->words[p->used + j].role == ACT_PATHNAME)
      p->uses_patterns = true;
  owner->words = p->used;
  owner->count = count;
  p->used += count;
  return SHELL_DEP_OK;
}

shell_dep_error_t act_compile(const char *s, size_t length,
                              act_program_t *out) {
  return compile_profile(NULL, NULL, false, false, false, false, false, NULL,
                         false, false, false, false, false, false, false, NULL,
                         s, length, out);
}

static bool test_is(act_field_t v, const char *q) {
  return strlen(q) == v.length && !memcmp(v.data, q, v.length);
}
static shell_dep_error_t test_fields(const act_field_t *v, unsigned count,
                                     unsigned char *raw) {
  bool truth;
  if (count < 2)
    truth = count && v[0].length;
  else if (count == 2) {
    if (test_is(v[0], "-n"))
      truth = v[1].length != 0;
    else if (test_is(v[0], "-z") || test_is(v[0], "!"))
      truth = !v[1].length;
    else
      return SHELL_DEP_EUNMODELED;
  } else if (count == 3 && (test_is(v[1], "=") || test_is(v[1], "==") ||
                            test_is(v[1], "!="))) {
    truth = (v[0].length == v[2].length &&
             !memcmp(v[0].data, v[2].data, v[0].length)) != test_is(v[1], "!=");
  } else if ((count == 4 ||
              (count == 3 && shell_numeric_comparison(v[1].data, v[1].length) ==
                                 SHELL_NUMERIC_NONE)) &&
             test_is(v[0], "!")) {
    unsigned char inner;
    shell_dep_error_t st = test_fields(v + 1, count - 1, &inner);
    if (st != SHELL_DEP_OK)
      return st;
    *raw = inner == 2 ? 2u : !inner;
    return SHELL_DEP_OK;
  } else if (count == 3) {
    shell_numeric_comparison_t comparison =
        shell_numeric_comparison(v[1].data, v[1].length);
    if (comparison == SHELL_NUMERIC_NONE)
      return SHELL_DEP_EUNMODELED;
    shell_test_value_t a = {0}, b = {0};
    if (!shell_test_set_value(&a, v[0].data, v[0].length) ||
        !shell_test_set_value(&b, v[2].data, v[2].length))
      return SHELL_DEP_ETRUNC;
    if (!a.number || !b.number) {
      *raw = 2;
      return SHELL_DEP_OK;
    }
    truth = shell_numeric_compare(comparison, a.integer, b.integer);
  } else
    return SHELL_DEP_EUNMODELED;
  *raw = truth ? 0u : 1u;
  return SHELL_DEP_OK;
}

shell_dep_error_t act_predicate(const char *s, const shell_source_span_t *v,
                                unsigned count, unsigned char *raw) {
  if (count > SHELL_ACT_ARGS)
    return SHELL_DEP_ETRUNC;
  act_field_t fields[SHELL_ACT_ARGS] = {0};
  for (unsigned j = 0; j < count; ++j)
    fields[j] = (act_field_t){s + v[j].start, v[j].length};
  return test_fields(fields, count, raw);
}
shell_dep_error_t act_status_operand(const char *s, shell_source_span_t span,
                                     unsigned char *out) {
  shell_test_value_t value = {0};
  if (!shell_test_set_value(&value, s + span.start, span.length))
    return SHELL_DEP_ETRUNC;
  if (!value.number)
    return SHELL_DEP_EUNMODELED;
  *out = (unsigned char)value.integer;
  return SHELL_DEP_OK;
}

shell_dep_error_t act_selector(act_program_t *p, shell_source_span_t selector,
                               bool positional, act_op_t *op) {
  const char *s = p->source;
  op->arity_subject = false;
  if (p->foreground_pipes && pipeline_word(s, selector, op))
    return SHELL_DEP_OK;
  if (positional &&
      (spelling(s, selector, "$#") || spelling(s, selector, "\"$#\"") ||
       spelling(s, selector, "${#}") || spelling(s, selector, "\"${#}\""))) {
    op->status_subject = false;
    op->arity_subject = true;
    return SHELL_DEP_OK;
  }
  if (spelling(s, selector, "$?") || spelling(s, selector, "\"$?\"") ||
      spelling(s, selector, "${?}") || spelling(s, selector, "\"${?}\"")) {
    op->status_subject = true;
    return SHELL_DEP_OK;
  }
  act_word_t word = {0};
  if (p->numbers && number_word(s, selector, true, &word)) { /* Pure scalar. */
  } else if (act_match_word(s, selector, false, &word))
    p->uses_matches = true;
  else if (p->indexed_arrays && act_array_subject(s, selector, &word)) {
    if ((word.role != ACT_SIZE && word.role != ACT_ELEMENT) ||
        (!positional && word.other == ACT_INDEX))
      return SHELL_DEP_EUNMODELED;
  } else if (act_pattern_word(s, selector))
    word = (act_word_t){.bytes = selector};
  else if (!act_operand(s, selector, (shell_source_span_t){0}, &word) &&
           !(p->choices && act_choice_decode(s, selector, &word))) {
    if (selector.length < 2 || s[selector.start] != '$')
      return SHELL_DEP_EUNMODELED;
    ++selector.start;
    --selector.length;
    if (selector.length >= 2 && s[selector.start] == '{' &&
        s[selector.start + selector.length - 1] == '}') {
      ++selector.start;
      selector.length -= 2;
    }
    if (selector.length == 1 && s[selector.start] >= '1' &&
        s[selector.start] <= '9') {
      word.role = ACT_INDEX;
      word.index = s[selector.start] - '0';
    } else if (scalar_name(s, selector))
      word = (act_word_t){.role = ACT_NAMED, .bytes = selector};
    else
      return SHELL_DEP_EUNMODELED;
  }
  if (word.role == ACT_VECTOR || (!positional && word.role == ACT_INDEX))
    return SHELL_DEP_EUNMODELED;
  if (p->used == ACT_WORDS)
    return SHELL_DEP_ETRUNC;
  op->status_subject = false;
  op->words = p->used;
  p->words[p->used++] = word;
  return SHELL_DEP_OK;
}

bool shell_act_cell_current(const shell_act_request_t *r,
                            const shell_act_iteration_t *v) {
  const act_jobs_t *state = &r->environment->machine->jobs;
  const act_array_t *map = act_array_get(state, r->source, v->array);
  const act_cell_t *hit;
  return map &&
         act_array_find(map, r->source, v->subscript, &hit) == SHELL_DEP_OK &&
         hit && hit->version == v->cell_version;
}

shell_dep_error_t shell_act_capture(const char *bank, size_t size,
                                    shell_source_span_t bytes,
                                    shell_source_span_t *value,
                                    unsigned *lost) {
  if (bytes.start > size || bytes.length > size - bytes.start ||
      memchr(bank + bytes.start, 0, bytes.length))
    return SHELL_DEP_EUNMODELED;
  unsigned initial = bytes.length;
  while (bytes.length && bank[bytes.start + (size_t)bytes.length - 1] == '\n')
    --bytes.length;
  *lost = initial - bytes.length;
  *value = bytes;
  return SHELL_DEP_OK;
}

shell_dep_error_t shell_act_job_binding(const shell_act_request_t *r,
                                        const char *name, size_t length,
                                        unsigned *token) {
  if (!r->environment || r->worker)
    return SHELL_DEP_EUNMODELED;
  const act_machine_t *m = r->environment->machine;
  if (m->prefix_name.length == length &&
      !memcmp(name, r->source + m->prefix_name.start, length))
    return SHELL_DEP_EUNMODELED;
  for (unsigned k = m->jobs.bindings; k; --k) {
    const act_binding_t *b = m->jobs.saved + k - 1;
    if (b->name.length != length ||
        memcmp(name, r->source + b->name.start, length))
      continue;
    if (b->kind != ACT_BIND_JOB)
      return SHELL_DEP_EUNMODELED;
    *token = b->token;
    return SHELL_DEP_OK;
  }
  return SHELL_DEP_EUNMODELED;
}

shell_dep_error_t shell_act_umask(const char *text, size_t length,
                                  unsigned before, unsigned *after,
                                  unsigned char *raw) {
  if (before > 0777u)
    return SHELL_DEP_EUNMODELED;
  bool invalid;
  uint32_t effect = shell_umask_operand(text, length, &invalid);
  if (effect == SHELL_DEP_UMASK_UNKNOWN)
    return SHELL_DEP_EUNMODELED;
  uint32_t start = before | ((0777u ^ before) << SHELL_DEP_UMASK_CLEAR_SHIFT);
  uint32_t bits = shell_umask_transfer_bits(effect, start);
  if (((bits | (bits >> SHELL_DEP_UMASK_CLEAR_SHIFT)) & 0777u) != 0777u)
    return SHELL_DEP_EUNMODELED;
  *raw = invalid ? 1u : 0u;
  *after = bits & 0777u;
  return SHELL_DEP_OK;
}

shell_dep_error_t
shell_act_prepare_products(char *bank, size_t n, size_t capacity,
                           const shell_act_entry_t *e, shell_product_t *scratch,
                           unsigned slots, shell_product_table_t *out) {
  size_t used = e->bank_size ? e->bank_size : n;
  if (n > used || used > capacity || e->products)
    return SHELL_DEP_EUNMODELED;
  if (used > 65536u)
    return SHELL_DEP_ETRUNC;
  act_program_t p;
  shell_dep_error_t st = compile_profile(
      e->numbers, NULL, true, e->conditions, e->scalar_output,
      e->indexed_arrays, e->saved_results, e->positionals, e->subshells,
      e->brace_groups, e->extended_loops, e->case_dispatch, e->foreground_pipes,
      e->parameter_choices, e->handoffs, e->io, bank, n, &p);
  if (st)
    return st;
  shell_source_span_t words[SHELL_PRODUCT_FIELDS];
  unsigned count = 0;
  for (unsigned j = 0; j < p.used; j++) {
    if (p.words[j].role != ACT_PRODUCT)
      continue;
    if (count == slots || count == SHELL_PRODUCT_FIELDS)
      return SHELL_DEP_ETRUNC;
    shell_source_span_t word = p.words[j].bytes;
    unsigned k = count++;
    while (k && words[k - 1u].start > word.start) {
      words[k] = words[k - 1u];
      --k;
    }
    words[k] = word;
  }
  if (count)
    return shell_product_prepare(bank, used, capacity, words, count, scratch,
                                 out);
  *out = (shell_product_table_t){scratch, 0, (unsigned)used, (unsigned)used};
  return SHELL_DEP_OK;
}

bool shell_act_counter_current(const shell_act_request_t *r,
                               const shell_act_iteration_t *v) {
  if (!v->measured)
    return false;
  shell_act_iteration_t live = {.counter = v->counter};
  act_counter_sample(&r->environment->machine->jobs, r->source, &live);
  return live.measured && live.index == v->index &&
         live.counter_scope == v->counter_scope;
}

bool shell_act_counter_cell_current(const shell_act_request_t *r,
                                    const shell_act_iteration_t *v) {
  if (!v->present)
    return false;
  const act_jobs_t *state = &r->environment->machine->jobs;
  const act_array_t *map = act_array_get(state, r->source, v->watched_array);
  const act_cell_t *hit;
  return map &&
         act_array_find(map, r->source, v->counter_value, &hit) ==
             SHELL_DEP_OK &&
         hit && hit->version == v->watched_version;
}
