#include "../shellgate/src/sg_activation_internal.h"
#include "../shellsplit/src/shell_activation_internal.h"
#include "sg_activation.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(x)                                                               \
  do {                                                                         \
    if (!(x)) {                                                                \
      fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x);                  \
      exit(1);                                                                 \
    }                                                                          \
  } while (0)
#define FIELD(a, b) ((shell_source_span_t){a, b})
static void positional_windows_preserve_field_identity(void) {
  shell_source_span_t data[] = {FIELD(2, 2), FIELD(5, 0), FIELD(7, 3)};
  shell_act_args_t a = {data, 3}, out;
  CHECK(shell_act_slice(a, 2, false, 0, &out) == SHELL_DEP_OK &&
        out.count == 2 && out.fields == data + 1 && !out.fields[0].length);
  CHECK(shell_act_slice(a, -1, true, 2, &out) == SHELL_DEP_OK &&
        out.count == 1 && out.fields[0].start == 7);
  CHECK(shell_act_slice(a, 0, false, 0, &out) == SHELL_DEP_EUNMODELED &&
        out.count == 1);
  CHECK(shell_act_slice(a, 4, false, 0, &out) == SHELL_DEP_OK && !out.count);
  CHECK(shell_act_slice(a, -4, false, 0, &out) == SHELL_DEP_EUNMODELED);
  CHECK(shell_act_slice(a, INT32_MIN, true, 1, &out) == SHELL_DEP_OK &&
        !out.count);
}

static void mixed_expansion_keeps_empty_members(void) {
  shell_source_span_t data[] = {FIELD(1, 0), FIELD(2, 2), FIELD(5, 1)};
  shell_act_args_t args = {data, 3};
  act_word_t words[] = {{.role = ACT_INDEX, .index = 1},
                        {.role = ACT_VECTOR, .index = 2},
                        {.role = ACT_LITERAL, .bytes = FIELD(7, 1)},
                        {.role = ACT_ITERATOR}};
  act_values_t v;
  CHECK(act_expand(words, 4, args, data + 2, &v) == SHELL_DEP_OK &&
        v.count == 5 && !v.fields[0].length && v.fields[1].start == 2 &&
        v.fields[3].start == 7 && v.fields[4].start == 5);
  words[0].index = 4;
  CHECK(act_expand(words, 2, args, NULL, &v) == SHELL_DEP_EUNMODELED &&
        v.count == 5);
  words[0].role = ACT_VECTOR;
  CHECK(act_expand(words, 2, args, NULL, &v) == SHELL_DEP_OK && v.count == 2);
  words[0].index = 1;
  words[1].index = 1;
  shell_source_span_t full[SHELL_ACT_ARGS] = {0};
  CHECK(act_expand(words, 2, (shell_act_args_t){full, SHELL_ACT_ARGS}, NULL,
                   &v) == SHELL_DEP_ETRUNC);
}

static void same_definition_requires_actual_descent(void) {
  act_stack_t s = {0};
  act_values_t v = {.count = 2, .fields = {FIELD(4, 1), FIELD(6, 1)}};
  CHECK(act_enter(&s, 1, &v, true) == SHELL_DEP_OK);
  CHECK(act_enter(&s, 2, &v, false) == SHELL_DEP_OK &&
        act_enter(&s, 1, &v, false) == SHELL_DEP_EUNMODELED && s.depth == 2);
  v.count = 1;
  v.fields[0] = FIELD(6, 1);
  CHECK(act_enter(&s, 1, &v, false) == SHELL_DEP_OK);
  CHECK(act_enter(&s, 1, &v, false) == SHELL_DEP_EUNMODELED);
  act_leave(&s);
  act_leave(&s);
  CHECK(s.frames[0].tested && s.frames[0].values.fields[0].start == 4);
  act_leave(&s);
  CHECK(act_enter(&s, 1, &v, false) == SHELL_DEP_OK);
  for (unsigned i = 1; i < SHELL_SAIR_MAX_ACTIVE_FUNCTIONS; ++i)
    CHECK(act_enter(&s, 10 + i, &v, false) == SHELL_DEP_OK);
  CHECK(act_enter(&s, 20, &v, false) == SHELL_DEP_ETRUNC);
}

static void tested_context_and_skipped_suffix_are_distinct(void) {
  for (unsigned i = 0; i < 256u; ++i) {
    act_context_t left =
        act_context(ACT_ALWAYS, ACT_AND, false, (unsigned char)i);
    CHECK(left.run && left.tested &&
          act_complete((unsigned char)i, true, left.tested, false).reason ==
              ACT_FALLTHROUGH);
    CHECK(act_context(ACT_AND, ACT_ALWAYS, false, (unsigned char)i).run ==
          (i == 0));
    CHECK(act_context(ACT_OR, ACT_ALWAYS, false, (unsigned char)i).run ==
          (i != 0));
    CHECK(act_context(ACT_ALWAYS, ACT_ALWAYS, true, (unsigned char)i).tested);
    CHECK(act_complete((unsigned char)i, true, false, false).reason ==
          (i ? ACT_ABORT : ACT_FALLTHROUGH));
    CHECK(act_complete((unsigned char)i, true, false, true).reason ==
          ACT_RETURN);
  }
}

static void canonical_call_fields_do_not_reparse_values(void) {
  shell_source_span_t fields[] = {FIELD(4, 3), FIELD(8, 0), FIELD(4, 3)};
  shell_act_request_t r = {
      .source = "cmd A B ", .command = FIELD(0, 3), .args = {fields, 3}};
  char buf[32] = {'x'};
  size_t n;
  CHECK(shell_act_netargv(&r, NULL, 0, &n) == SHELL_DEP_ETRUNC && n == 21);
  CHECK(shell_act_netargv(&r, buf, n - 1u, &n) == SHELL_DEP_ETRUNC &&
        buf[0] == 'x');
  CHECK(shell_act_netargv(&r, buf, sizeof buf, &n) == SHELL_DEP_OK &&
        !memcmp(buf, "3:cmd,3:A B,0:,3:A B,", n));
}

typedef struct {
  unsigned count;
  unsigned wait_guard[128];
  unsigned wait_case[128];
  unsigned joined[128];
  unsigned saved_group[128], saved_member[128];
  unsigned compared[128];
  unsigned decision[128], guard_source[128], outer_guard[128];
  unsigned captured[128], saved_byte[128];
  unsigned workers[128], arm[128], producer[128], forwarded[128];
  bool forced[128];
  bool guard[128];
  bool live_cell[128];
  unsigned pass[128], item[128], parent[128], map_key[128], map_value[128],
      population[128];
  unsigned fields[128], globs[128], stage[128], group[128], stage_source[128];
  uint64_t executables[128];
  uint32_t masks[128];
  unsigned char status[128];
  unsigned opened, accepted;
  unsigned modes[128], in_fd[128], out_fd[128], err_fd[128];
  unsigned first_arg[128], entry_count[128];
  unsigned child[128], outer_shell[128];
  unsigned caller[128], call[128];
  unsigned depth[128], arg[128], head[128];
  bool tested[128];
} seen_t;
static shell_dep_error_t observe(const shell_act_request_t *r,
                                 unsigned char *raw, void *opaque) {
  seen_t *s = opaque;
  unsigned n = s->count++;
  s->joined[n] = r->join ? r->join->owner : 0;
  CHECK(r->ordinal == n && n < 128);
  if (r->decision) {
    s->wait_guard[n] = r->decision->joined;
    s->decision[n] = r->decision->identity;
    s->compared[n] = r->decision->compared;
    s->guard_source[n] = r->decision->producer;
    if (r->decision->outer)
      s->outer_guard[n] = r->decision->outer->producer;
  }
  s->workers[n] = r->worker;
  if (r->child) {
    s->child[n] = r->child->identity;
    if (r->child->parent)
      s->outer_shell[n] = r->child->parent->identity;
  }
  if (r->stage) {
    s->stage[n] = r->stage->number;
    s->group[n] = r->stage->identity;
  }
  if (r->fds) {
    s->in_fd[n] = r->fds->slot[0].origin;
    s->out_fd[n] = r->fds->slot[1].origin;
    s->err_fd[n] = r->fds->slot[2].origin;
  }
  if (r->dispatch) {
    s->saved_group[n] = r->dispatch->saved_pipeline;
    s->saved_member[n] = r->dispatch->saved_stage;
    s->wait_case[n] = r->dispatch->joined;
    s->captured[n] = r->dispatch->saved_source;
    s->saved_byte[n] = r->dispatch->saved_byte;
    s->arm[n] = r->dispatch->entry;
    s->producer[n] = r->dispatch->producer;
    s->forwarded[n] = r->dispatch->forwarded;
    s->stage_source[n] = r->dispatch->stage_producer;
    s->forced[n] = r->dispatch->forced;
  }
  if (r->iteration) {
    s->pass[n] = r->iteration->pass;
    s->guard[n] = r->iteration->guard;
    s->item[n] = r->iteration->item.start;
    if (r->iteration->array.length)
      s->live_cell[n] = shell_act_cell_current(r, r->iteration);
    s->map_key[n] = r->iteration->subscript.start;
    s->map_value[n] = r->iteration->element.start;
    s->population[n] = r->iteration->population;
    s->parent[n] = r->iteration->outer ? r->iteration->outer->id : 0;
  }
  s->fields[n] = r->args.count;
  s->globs[n] = r->glob_count;
  s->executables[n] = r->executable;
  s->masks[n] = r->live;
  if (r->call) {
    CHECK(r->call->identity == r->activation);
    s->entry_count[n] = r->call->entry.count;
    if (s->entry_count[n])
      s->first_arg[n] = r->call->entry.fields[0].start;
    s->call[n] = r->call->identity;
    if (r->call->caller)
      s->caller[n] = r->call->caller->identity;
  }
  s->depth[n] = r->depth;
  s->modes[n] = r->character_mode;
  s->tested[n] = r->tested;
  s->head[n] = r->command.start;
  s->arg[n] = r->args.count ? r->args.fields[0].start : UINT32_MAX;
  *raw = s->status[n];
  return SHELL_DEP_OK;
}
static void only_reached_requests_get_status(void) {
  act_program_t p = {.source = "a b c",
                     .errexit = true,
                     .count = 3,
                     .ops = {{.head = FIELD(0, 1)},
                             {.head = FIELD(2, 1), .incoming = ACT_AND},
                             {.head = FIELD(4, 1), .incoming = ACT_OR}}};
  seen_t s = {.status = {9, 17}};
  shell_act_report_t r;
  CHECK(act_analyze(&p, observe, &s, &r) == SHELL_DEP_OK && s.count == 2 &&
        s.head[1] == 4 && s.tested[0] && !s.tested[1] && r.aborted &&
        r.status == 17);
  s = (seen_t){.status = {0, 0}};
  CHECK(act_analyze(&p, observe, &s, &r) == SHELL_DEP_OK && s.count == 2 &&
        s.head[1] == 2 && !r.aborted && !r.status);
}

static void nested_calls_get_their_own_frames(void) {
  act_program_t p = {.source = "A B F G",
                     .entry = 3,
                     .definitions = 2,
                     .count = 4,
                     .defs = {{.begin = 0, .end = 2}, {.begin = 2, .end = 3}},
                     .ops = {{.kind = ACT_CALL, .definition = 1, .count = 1},
                             {.head = FIELD(4, 1), .words = 1, .count = 1},
                             {.head = FIELD(6, 1), .words = 1, .count = 1},
                             {.kind = ACT_CALL, .words = 2, .count = 1}},
                     .words = {{.bytes = FIELD(2, 1)},
                               {.role = ACT_INDEX, .index = 1},
                               {.bytes = FIELD(0, 1)}}};
  seen_t s = {.status = {3, 7}};
  shell_act_report_t report;
  CHECK(act_analyze(&p, observe, &s, &report) == SHELL_DEP_OK &&
        report.calls == 2 && report.peak_depth == 2 && report.status == 7);
  CHECK(s.count == 2 && s.arg[0] == 2 && s.depth[0] == 2 && s.arg[1] == 0 &&
        s.depth[1] == 1);
  p.errexit = true;
  s = (seen_t){.status = {9}};
  CHECK(act_analyze(&p, observe, &s, &report) == SHELL_DEP_OK &&
        report.aborted && report.status == 9 && s.count == 1);
}

static void return_unwinds_one_frame_not_the_parent(void) {
  act_program_t p = {.source = "a b c",
                     .entry = 3,
                     .count = 5,
                     .definitions = 1,
                     .defs = {{.begin = 0, .end = 3}},
                     .ops = {{.head = FIELD(0, 1)},
                             {.kind = ACT_RETURN_LAST},
                             {.head = FIELD(2, 1)},
                             {.kind = ACT_CALL},
                             {.head = FIELD(4, 1), .incoming = ACT_OR}},
                     .errexit = true};
  shell_act_report_t r;
  seen_t s = {.status = {29, 0}};
  CHECK(act_analyze(&p, observe, &s, &r) == SHELL_DEP_OK && !r.aborted &&
        s.count == 2 && s.head[1] == 4 && s.tested[0]);
  p.ops[1].kind = ACT_RETURN_BYTE;
  p.ops[1].value = 0;
  s = (seen_t){.status = {7}};
  CHECK(act_analyze(&p, observe, &s, &r) == SHELL_DEP_OK && s.count == 1 &&
        !r.status);
  p.ops[1].value = 255;
  p.ops[4].incoming = ACT_ALWAYS;
  s = (seen_t){0};
  CHECK(act_analyze(&p, observe, &s, &r) == SHELL_DEP_OK && r.status == 255 &&
        r.aborted && s.count == 1);
}

static void recursive_base_stops_before_missing_argument(void) {
  act_program_t p = {.source = "A B p q",
                     .entry = 5,
                     .count = 6,
                     .definitions = 1,
                     .defs = {{.begin = 0, .end = 5}},
                     .ops = {{.kind = ACT_ARITY},
                             {.kind = ACT_RETURN_BYTE, .incoming = ACT_OR},
                             {.head = FIELD(4, 1), .count = 1},
                             {.kind = ACT_CALL, .words = 1, .count = 1},
                             {.head = FIELD(6, 1), .count = 1},
                             {.kind = ACT_CALL, .words = 2, .count = 2}},
                     .words = {{.role = ACT_INDEX, .index = 1},
                               {.role = ACT_VECTOR, .index = 2},
                               {.bytes = FIELD(0, 1)},
                               {.bytes = FIELD(2, 1)}}};
  shell_act_report_t r;
  seen_t s = {.status = {0, 0, 3, 23}};
  CHECK(act_analyze(&p, observe, &s, &r) == SHELL_DEP_OK && r.peak_depth == 3 &&
        r.calls == 3 && r.status == 23);
  CHECK(s.count == 4 && s.arg[0] == 0 && s.arg[1] == 2 && s.arg[2] == 2 &&
        s.arg[3] == 0);
  p.words[1].index = 1;
  s = (seen_t){0};
  CHECK(act_analyze(&p, observe, &s, &r) == SHELL_DEP_EUNMODELED &&
        s.count == 1);
  p.ops[5].count = 0;
  s = (seen_t){0};
  CHECK(act_analyze(&p, observe, &s, &r) == SHELL_DEP_OK && !s.count &&
        !r.status);
}

static void implicit_for_takes_snapshot_and_last_completed_status(void) {
  act_program_t p = {.source = "A B w",
                     .definitions = 1,
                     .defs = {{.end = 2}},
                     .count = 3,
                     .entry = 2,
                     .ops = {{.kind = ACT_FOR, .end = 2},
                             {.head = FIELD(4, 1), .count = 1},
                             {.kind = ACT_CALL, .words = 1, .count = 2}},
                     .words = {{.role = ACT_ITERATOR},
                               {.bytes = FIELD(0, 1)},
                               {.bytes = FIELD(2, 1)}}};
  seen_t s = {.status = {3, 8}};
  shell_act_report_t r;
  CHECK(act_analyze(&p, observe, &s, &r) == SHELL_DEP_OK && s.count == 2 &&
        s.arg[0] == 0 && s.arg[1] == 2 && r.status == 8);
  s = (seen_t){0};
  p.ops[2].count = 0;
  CHECK(act_analyze(&p, observe, &s, &r) == SHELL_DEP_OK && !s.count &&
        !r.status);
  p.ops[2].count = 2;
  p.ops[1] = (act_op_t){.kind = ACT_RETURN_BYTE, .value = 13};
  CHECK(act_analyze(&p, observe, &s, &r) == SHELL_DEP_OK && r.status == 13 &&
        r.steps == 3);
}

static void tested_call_does_not_suppress_then_branch(void) {
  act_program_t p = {
      .source = "a b c",
      .entry = 2,
      .count = 5,
      .errexit = true,
      .definitions = 1,
      .defs = {{.end = 2}},
      .ops = {{.head = FIELD(0, 1)},
              {.head = FIELD(2, 1)},
              {.kind = ACT_IF, .then_start = 4, .else_start = 5, .end = 5},
              {.kind = ACT_CALL},
              {.head = FIELD(4, 1)}}};
  seen_t s = {.status = {3, 0, 9}};
  shell_act_report_t r;
  CHECK(act_analyze(&p, observe, &s, &r) == SHELL_DEP_OK && s.count == 3 &&
        s.tested[0] && s.tested[1] && !s.tested[2] && r.aborted &&
        r.status == 9);
  p.ops[1].incoming = ACT_AND;
  s = (seen_t){.status = {3}};
  CHECK(act_analyze(&p, observe, &s, &r) == SHELL_DEP_OK && s.count == 1 &&
        !r.aborted && !r.status);
  p.ops[2].else_start = 4;
  s = (seen_t){.status = {3, 7}};
  CHECK(act_analyze(&p, observe, &s, &r) == SHELL_DEP_OK && s.count == 2 &&
        r.aborted && r.status == 7);
}

static void whole_operands_reject_partial_evaluation(void) {
  act_word_t w;
  CHECK(act_operand("'a b'", FIELD(0, 5), FIELD(0, 0), &w) &&
        w.bytes.length == 3 && w.bytes.start == 1);
  CHECK(act_operand("\"$1\"", FIELD(0, 4), FIELD(0, 0), &w) &&
        w.role == ACT_INDEX && w.index == 1);
  CHECK(act_operand("\"$x\"x", FIELD(0, 4), FIELD(4, 1), &w) &&
        w.role == ACT_ITERATOR);
  CHECK(act_operand("\"$@\"", FIELD(0, 4), FIELD(0, 0), &w) &&
        w.role == ACT_VECTOR);
  CHECK(!act_operand("\"$12\"", FIELD(0, 5), FIELD(0, 0), &w));
  CHECK(!act_operand("$1", FIELD(0, 2), FIELD(0, 0), &w));
  CHECK(!act_operand("\"x$1\"", FIELD(0, 5), FIELD(0, 0), &w));
}

static void slice_role_not_default_operator(void) {
  act_word_t w;
  const char *tail = "\"${@:2}\"";
  CHECK(act_operand(tail, FIELD(0, strlen(tail)), FIELD(0, 0), &w) &&
        w.role == ACT_VECTOR && w.index == 2 && !w.limited);
  const char *part = "\"${@: -2:1}\"";
  CHECK(act_operand(part, FIELD(0, strlen(part)), FIELD(0, 0), &w) &&
        w.index == -2 && w.limited && w.length == 1);
  const char *bad[] = {"\"${@:-2}\"", "\"${@:0}\"", "\"${@:1:-1}\"",
                       "\"${@:i++}\"", "\"${@:01}\""};
  for (unsigned i = 0; i < sizeof bad / sizeof *bad; ++i)
    CHECK(!act_operand(bad[i], FIELD(0, strlen(bad[i])), FIELD(0, 0), &w));
}

static void tokenized_connector_ownership(void) {
  const char *s = "  dispatch 'x; y' \"$1\" && finish";
  act_request_t q;
  CHECK(act_request(s, 0, strlen(s), FIELD(0, 0), &q) == SHELL_DEP_OK &&
        q.count == 2 && q.next == ACT_AND && q.words[0].bytes.length == 4 &&
        !strcmp(s + q.after, "finish"));
  const char *bad[] = {"a | b", "a >out",  "a $1", "a $(b)",
                       "a &&",  "$name x", "a *"};
  for (unsigned j = 0; j < sizeof bad / sizeof *bad; ++j)
    CHECK(act_request(bad[j], 0, strlen(bad[j]), FIELD(0, 0), &q) !=
          SHELL_DEP_OK);
}

static void only_complete_declaration_prefixes(void) {
  act_inventory_t inv;
  const char *s = "set -e; f(){ a; }; g(){ f; }; if g; then b; fi";
  CHECK(act_inventory(s, strlen(s), &inv) == SHELL_DEP_OK && inv.errexit &&
        inv.definitions == 2 && !strcmp(s + inv.root, "if g; then b; fi"));
  const char *bad[] = {"f(){ true; } >out; f", "f(){ a; }; f(){ b; }; f",
                       "early; f(){ b; }; f", "f(){ g(){ b; }; }; f",
                       "f(){ a; }; "};
  for (unsigned i = 0; i < sizeof bad / sizeof *bad; ++i)
    CHECK(act_inventory(bad[i], strlen(bad[i]), &inv) != SHELL_DEP_OK);
}

static void source_links_forward_calls_and_rejects_bad_suffix(void) {
  act_program_t p;
  const char *source =
      "outer(){ inner \"$1\"; a \"$1\"; }; inner(){ b \"$1\"; }; outer Q";
  CHECK(act_compile(source, strlen(source), &p) == SHELL_DEP_OK &&
        p.definitions == 2 && p.entry == 3);
  seen_t s = {.status = {8, 4}};
  shell_act_report_t r;
  CHECK(act_analyze(&p, observe, &s, &r) == SHELL_DEP_OK && s.count == 2 &&
        s.depth[0] == 2 && s.depth[1] == 1 && s.arg[0] == s.arg[1] &&
        source[s.arg[0]] == 'Q' && r.status == 4);
  source = "outer(){ a; }; outer; z >out";
  CHECK(act_compile(source, strlen(source), &p) == SHELL_DEP_EUNMODELED);
  source = "outer(){ a; }; outer \"$1\"";
  CHECK(act_compile(source, strlen(source), &p) == SHELL_DEP_EUNMODELED);
}

static void builtins_never_acquire_external_outcomes(void) {
  const char *s = "f(){ false; return; unreachable; }; f || handle";
  act_program_t p;
  seen_t seen = {.status = {27}};
  shell_act_report_t report;
  CHECK(act_compile(s, strlen(s), &p) == SHELL_DEP_OK &&
        act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        report.status == 27 && seen.count == 1 && !seen.depth[0]);
  s = "f(){ true; return 255; }; f";
  CHECK(act_compile(s, strlen(s), &p) == SHELL_DEP_OK &&
        act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        report.status == 255 && !report.requests);
  const char *bad[] = {"return 1", "f(){ return 256; }; f",
                       "f(){ eval command; }; f", "f(){ set +e; }; f",
                       "true(){ a; }; true"};
  for (unsigned j = 0; j < sizeof bad / sizeof *bad; ++j)
    CHECK(act_compile(bad[j], strlen(bad[j]), &p) != SHELL_DEP_OK);
}

static void recursive_source_retains_pop_arguments(void) {
  const char *s = "run(){ (( $# )) || return 0; push_env \"$1\"; run "
                  "\"${@:2}\"; pop_env \"$1\"; }; run A B";
  act_program_t p;
  seen_t seen = {0};
  shell_act_report_t r;
  CHECK(act_compile(s, strlen(s), &p) == SHELL_DEP_OK &&
        act_analyze(&p, observe, &seen, &r) == SHELL_DEP_OK);
  CHECK(r.peak_depth == 3 && seen.count == 4 && s[seen.arg[0]] == 'A' &&
        s[seen.arg[1]] == 'B' && seen.arg[1] == seen.arg[2] &&
        seen.arg[0] == seen.arg[3]);
  s = "run(){ (( $# )) || return 0; run \"$@\"; }; run A";
  CHECK(act_compile(s, strlen(s), &p) == SHELL_DEP_OK &&
        act_analyze(&p, observe, &seen, &r) == SHELL_DEP_EUNMODELED);
  s = "run(){ (( $# + 1 )) || return 0; }; run A";
  CHECK(act_compile(s, strlen(s), &p) == SHELL_DEP_EUNMODELED);
}

static void two_source_loops_do_not_inherit_the_last_binding(void) {
  const char *s = "run(){ for x; do push_env \"$x\"; done; for x; do pop_env "
                  "\"$x\"; done; }; run A B";
  act_program_t p;
  seen_t seen = {0};
  shell_act_report_t r;
  CHECK(act_compile(s, strlen(s), &p) == SHELL_DEP_OK &&
        act_analyze(&p, observe, &seen, &r) == SHELL_DEP_OK);
  CHECK(seen.count == 4 && s[seen.arg[0]] == 'A' && s[seen.arg[1]] == 'B' &&
        seen.arg[0] == seen.arg[2] && seen.arg[1] == seen.arg[3]);
  const char *bad[] = {"f(){ for x in; do a; done; }; f A",
                       "f(){ for x; do g; done; }; g(){ a; }; f A",
                       "f(){ for IFS; do a; done; }; f A"};
  for (unsigned i = 0; i < sizeof bad / sizeof *bad; ++i)
    CHECK(act_compile(bad[i], strlen(bad[i]), &p) == SHELL_DEP_EUNMODELED);
}

static void failure_prevents_only_the_linked_activation(void) {
  const char *good = "set -e; f(){ prepare && activate; }; if f; then log; fi";
  const char *bad = "set -e; f(){ prepare; activate; }; if f; then log; fi";
  seen_t s = {.status = {9}};
  act_program_t p;
  shell_act_report_t report;
  CHECK(act_compile(good, strlen(good), &p) == SHELL_DEP_OK &&
        act_analyze(&p, observe, &s, &report) == SHELL_DEP_OK && s.count == 1 &&
        s.tested[0] && !report.status && !report.aborted);
  s = (seen_t){.status = {9}};
  CHECK(act_compile(bad, strlen(bad), &p) == SHELL_DEP_OK &&
        act_analyze(&p, observe, &s, &report) == SHELL_DEP_OK && s.count == 3 &&
        s.tested[1] && !s.tested[2]);
  const char *other = "set -e; f(){ prepare; activate; }; f";
  s = (seen_t){.status = {9}};
  CHECK(act_compile(other, strlen(other), &p) == SHELL_DEP_OK &&
        act_analyze(&p, observe, &s, &report) == SHELL_DEP_OK && s.count == 1 &&
        report.aborted && report.status == 9);
}

static shell_dep_error_t refuse_second(const shell_act_request_t *r,
                                       unsigned char *raw, void *context) {
  if (r->ordinal)
    return SHELL_DEP_EUNMODELED;
  return observe(r, raw, context);
}
static const shell_act_entry_t clean = {.clean_entry = true,
                                        .ordinary_bindings = true};
static void public_admission_is_all_or_unknown(void) {
  const char *s = "f(){ a; b; }; f";
  seen_t seen = {0};
  shell_act_report_t r = {.requests = 123};
  CHECK(shell_act_analyze(s, strlen(s), &(shell_act_entry_t){0}, observe, &seen,
                          &r) == SHELL_DEP_EUNMODELED &&
        !seen.count && r.requests == 123);
  CHECK(shell_act_analyze(s, strlen(s), &clean, refuse_second, &seen, &r) ==
            SHELL_DEP_EUNMODELED &&
        seen.count == 1 && r.requests == 123);
  seen = (seen_t){.status = {3, 4}};
  CHECK(shell_act_analyze(s, strlen(s), &clean, observe, &seen, &r) ==
            SHELL_DEP_OK &&
        r.status == 4 && r.requests == 2);
  s = "f(){ a; }; f; b >out";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &clean, observe, &seen, &r) !=
            SHELL_DEP_OK &&
        !seen.count && r.status == 4);
}

static void failed_exempt_prefix_is_not_a_second_failure(void) {
  const char *s = "set -e; if true; then alpha && beta; fi; gamma";
  seen_t seen = {.status = {7, 0}};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, strlen(s), &clean, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 2 && !report.aborted && report.status == 0);
  s = "set -e; f(){ if true; then alpha && beta; fi; }; f; gamma";
  seen = (seen_t){.status = {7, 0}};
  CHECK(shell_act_analyze(s, strlen(s), &clean, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 1 && report.aborted && report.status == 7);
  s = "set -e; f(){ for x; do alpha && beta; done; gamma; }; f A B";
  seen = (seen_t){.status = {7, 7, 0}};
  CHECK(shell_act_analyze(s, strlen(s), &clean, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 3 && !report.aborted && !report.status);
}

static st_policy_t *shape(const char *text) {
  st_policy_ctx_t *context = st_policy_ctx_new();
  CHECK(context);
  st_policy_t *policy = st_policy_new(context);
  st_policy_ctx_release(context);
  CHECK(policy);
  st_netpattern_t pattern = {0};
  CHECK(st_netpattern_from_cpl_owned(text, &pattern) == ST_OK);
  CHECK(st_policy_add_netpattern_view(
            policy, (st_netpattern_view_t){pattern.data, pattern.length}) ==
        ST_OK);
  st_netpattern_free(&pattern);
  return policy;
}
static void contracts_require_the_actual_invocation(void) {
  st_policy_t *a = shape("op *"), *b = shape("op A");
  sg_act_form_t f[] = {{.shape = a, .role = SG_ACT_SAVE, .key = 1},
                       {.shape = b, .role = SG_ACT_SAVE, .key = 1}};
  shell_source_span_t key = FIELD(3, 1);
  shell_act_request_t r = {
      .source = "op A B", .command = FIELD(0, 2), .args = {&key, 1}};
  sg_act_selection_t result;
  CHECK(sg_act_select(&r, f, 2, &result) == SHELL_DEP_OK &&
        result.key.start == 3 && result.keyed);
  f[1].raw = 7;
  CHECK(sg_act_select(&r, f, 2, &result) == SHELL_DEP_EUNMODELED);
  key.start = 5;
  CHECK(sg_act_select(&r, f, 2, &result) == SHELL_DEP_OK && !result.raw);
  CHECK(sg_act_select(&r, f + 1, 1, &result) == SHELL_DEP_EUNMODELED);
  f[0].key = 2;
  CHECK(sg_act_select(&r, f, 1, &result) == SHELL_DEP_EUNMODELED);
  st_policy_free(a);
  st_policy_free(b);
}

static const char nested_source[] =
    "run(){ (( $# )) || return 0; push_env \"$1\"; run \"${@:2}\"; pop_env "
    "\"$1\"; }; run A B";
static const char flat_source[] = "run(){ for x; do push_env \"$x\"; done; for "
                                  "x; do pop_env \"$x\"; done; }; run A B";
static sg_act_result_t evaluate(const char *s, const sg_act_rule_t *rule) {
  return sg_act_evaluate(s, strlen(s), &clean, rule);
}
static void recursive_restore_uses_the_caller_key(void) {
  st_policy_t *push = shape("push_env *"), *pop = shape("pop_env *");
  sg_act_form_t f[] = {{.shape = push, .role = SG_ACT_SAVE, .key = 1},
                       {.shape = pop, .role = SG_ACT_RESTORE, .key = 1}};
  sg_act_rule_t rule = {.id = 46, .forms = f, .count = 2, .lifo = true};
  sg_act_result_t r = evaluate(nested_source, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.report.calls == 3 &&
        r.peak_saved == 2 && !r.report.status);
  r = evaluate(flat_source, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.finding == SG_ACT_ORDER &&
        r.ordinal == 2 && !memcmp(flat_source + r.site.start, "pop_env", 7));
  CHECK(
      evaluate("push_env A; push_env A; pop_env A; pop_env A", &rule).status ==
      SG_EFFECT_NO_MATCH);
  CHECK(evaluate("pop_env A", &rule).finding == SG_ACT_UNDERFLOW);
  CHECK(evaluate("push_env A", &rule).finding == SG_ACT_UNBALANCED);
  CHECK(evaluate("push_env A; unknown", &rule).status == SG_EFFECT_UNKNOWN);
  st_policy_free(push);
  st_policy_free(pop);
}

static void failed_restore_can_be_retried_without_underflow(void) {
  st_policy_t *save = shape("save *"), *failed = shape("undo *"),
              *retry = shape("retry *");
  sg_act_form_t f[] = {
      {.shape = save, .role = SG_ACT_SAVE, .key = 1},
      {.shape = failed, .role = SG_ACT_RESTORE, .key = 1, .raw = 2},
      {.shape = retry, .role = SG_ACT_RESTORE, .key = 1}};
  sg_act_rule_t rule = {.lifo = true,
                        .forms = f,
                        .count = 3,
                        .successful_restore = true,
                        .successful_save = true};
  CHECK(evaluate("save A; undo A", &rule).finding == SG_ACT_UNBALANCED);
  CHECK(evaluate("save A; undo A || retry A", &rule).status ==
        SG_EFFECT_NO_MATCH);
  rule.successful_restore = false;
  CHECK(evaluate("save A; undo A || retry A", &rule).finding ==
        SG_ACT_UNDERFLOW);
  f[0].raw = 7;
  CHECK(evaluate("save A && retry A", &rule).status == SG_EFFECT_NO_MATCH);
  rule.successful_save = false;
  CHECK(evaluate("set -e; save A; retry A", &rule).finding ==
        SG_ACT_UNBALANCED);
  st_policy_free(save);
  st_policy_free(failed);
  st_policy_free(retry);
}

static void errexit_contract_checks_actual_activation(void) {
  st_policy_t *prep = shape("prepare"), *use = shape("activate"),
              *log = shape("log");
  sg_act_form_t forms[] = {{.shape = prep, .role = SG_ACT_PREPARE, .raw = 1},
                           {.shape = use, .role = SG_ACT_USE},
                           {.shape = log}};
  sg_act_rule_t rule = {.forms = forms, .count = 3, .prepared = true, .id = 47};
  const char *good = "set -e; f(){ prepare && activate; }; if f; then log; fi";
  const char *bad = "set -e; f(){ prepare; activate; }; if f; then log; fi";
  sg_act_result_t r = evaluate(good, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.report.requests == 1 &&
        !r.report.aborted);
  r = evaluate(bad, &rule);
  CHECK(r.finding == SG_ACT_UNPREPARED && r.ordinal == 1 &&
        r.report.requests == 3);
  r = evaluate("set -e; f(){ prepare; activate; }; f", &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.report.aborted);
  forms[0].raw = 0;
  CHECK(evaluate(bad, &rule).status == SG_EFFECT_NO_MATCH);
  CHECK(evaluate("f(){ prepare; }; g(){ activate; }; f; g", &rule).finding ==
        SG_ACT_UNPREPARED);
  CHECK(evaluate("g(){ prepare; }; f(){ g; activate; }; f", &rule).finding ==
        SG_ACT_UNPREPARED);
  st_policy_free(prep);
  st_policy_free(use);
  st_policy_free(log);
}

static void keyed_preparation_cannot_be_borrowed_or_spent_twice(void) {
  st_policy_t *prep = shape("check *"), *use = shape("use *");
  sg_act_form_t f[] = {{.shape = prep, .role = SG_ACT_PREPARE, .key = 1},
                       {.shape = use, .role = SG_ACT_USE, .key = 1}};
  sg_act_rule_t rule = {.forms = f,
                        .count = 2,
                        .prepared = true,
                        .same_prepared_key = true,
                        .consume_preparation = true};
  CHECK(evaluate("check A; use A", &rule).status == SG_EFFECT_NO_MATCH);
  CHECK(evaluate("check A; check B; use A", &rule).finding ==
        SG_ACT_UNPREPARED);
  CHECK(evaluate("check A; use A; use A", &rule).ordinal == 2);
  CHECK(evaluate("f(){ check B; }; check A; f; use A", &rule).status ==
        SG_EFFECT_NO_MATCH);
  CHECK(evaluate("check ''; use ''", &rule).status == SG_EFFECT_UNKNOWN);
  st_policy_free(prep);
  st_policy_free(use);
}

static void all_reached_failure_routes_not_a_body_cache(void) {
  st_policy_t *prep = shape("prepare"), *use = shape("activate"),
              *log = shape("log");
  sg_act_form_t f[] = {
      {.shape = prep, .role = SG_ACT_PREPARE, .alternative = true, .other = 17},
      {.shape = use, .role = SG_ACT_USE, .alternative = true, .other = 9},
      {.shape = log}};
  sg_act_rule_t rule = {.forms = f, .count = 3, .prepared = true, .id = 47};
  const char *good = "set -e; f(){ prepare && activate; }; if f; then log; fi";
  const char *bad = "set -e; f(){ prepare; activate; }; if f; then log; fi";
  sg_act_paths_t r = sg_act_paths(good, strlen(good), &clean, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.routes == 3 &&
        evaluate(good, &rule).status == SG_EFFECT_UNKNOWN);
  r = sg_act_paths(bad, strlen(bad), &clean, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.routes == 3 &&
        r.witness.finding == SG_ACT_UNPREPARED && r.witness.id == 47);
  const char *wide = "prepare; prepare; prepare; prepare; prepare; prepare; "
                     "prepare; prepare; prepare";
  r = sg_act_paths(wide, strlen(wide), &clean, &rule);
  CHECK(r.status == SG_EFFECT_UNKNOWN && r.analysis == SHELL_DEP_ETRUNC &&
        r.routes == 256);
  st_policy_free(prep);
  st_policy_free(use);
  st_policy_free(log);
}

static void completion_is_not_a_join(void) {
  act_jobs_t jobs = {0};
  unsigned token;
  for (unsigned j = 0; j < ACT_JOBS; ++j) {
    CHECK(act_launch(&jobs, FIELD(2, 5), &token) == SHELL_DEP_OK &&
          token == j + 1);
    CHECK(act_finish(&jobs, token, (unsigned char)j) == SHELL_DEP_OK);
    CHECK(jobs.peak == j + 1 && jobs.sites[j].start == 2);
  }
  CHECK(jobs.live == UINT32_MAX && jobs.completed == UINT32_MAX &&
        jobs.status[31] == 31);
  CHECK(act_launch(&jobs, FIELD(2, 5), &token) == SHELL_DEP_ETRUNC &&
        jobs.issued == ACT_JOBS);
}

static void saved_handles_are_values_not_live_names(void) {
  act_jobs_t jobs = {0};
  unsigned token;
  const char *s = "aba";
  CHECK(act_save_job(&jobs, s, FIELD(0, 1), FIELD(0, 0)) ==
        SHELL_DEP_EUNMODELED);
  CHECK(act_launch(&jobs, FIELD(0, 1), &token) == SHELL_DEP_OK);
  CHECK(act_save_job(&jobs, s, FIELD(0, 1), FIELD(0, 0)) == SHELL_DEP_OK);
  CHECK(act_save_job(&jobs, s, FIELD(1, 1), FIELD(2, 1)) == SHELL_DEP_OK);
  CHECK(act_launch(&jobs, FIELD(0, 1), &token) == SHELL_DEP_OK);
  CHECK(act_save_job(&jobs, s, FIELD(2, 1), FIELD(0, 0)) == SHELL_DEP_OK &&
        jobs.bindings == 2);
  CHECK(act_select_job(&jobs, s, FIELD(0, 1), &token) == SHELL_DEP_OK &&
        token == 2);
  CHECK(act_select_job(&jobs, s, FIELD(1, 1), &token) == SHELL_DEP_OK &&
        token == 1);
}

static void joins_consume_ownership_not_success(void) {
  act_jobs_t jobs = {0};
  unsigned t;
  unsigned char raw = 41;
  const char *s = "abc";
  for (unsigned i = 0; i < 3; i++) {
    CHECK(act_launch(&jobs, FIELD(i, 1), &t) == SHELL_DEP_OK);
    CHECK(act_save_job(&jobs, s, FIELD(i, 1), FIELD(0, 0)) == SHELL_DEP_OK);
    CHECK(act_finish(&jobs, t, (unsigned char)(5 + i)) == SHELL_DEP_OK);
  }
  shell_source_span_t v[] = {FIELD(0, 0), FIELD(2, 1)};
  CHECK(act_join(&jobs, s, v, 2, &raw) == SHELL_DEP_EUNMODELED &&
        jobs.live == 7 && raw == 41);
  v[1] = FIELD(0, 1);
  CHECK(act_join(&jobs, s, v, 2, &raw) == SHELL_DEP_OK && raw == 5 &&
        jobs.live == 2);
  CHECK(act_select_job(&jobs, s, FIELD(0, 0), &t) == SHELL_DEP_EUNMODELED);
  CHECK(act_join(&jobs, s, NULL, 0, &raw) == SHELL_DEP_OK && !raw &&
        !jobs.live);
  CHECK(act_launch(&jobs, FIELD(0, 1), &t) == SHELL_DEP_OK && t == 4 &&
        jobs.peak == 3);
  CHECK(act_join(&jobs, s, NULL, 0, &raw) == SHELL_DEP_EUNMODELED &&
        jobs.live == 8);
}

static void aborted_child_does_not_abort_parent(void) {
  act_program_t p = {.source = "A B F",
                     .entry = 2,
                     .count = 4,
                     .definitions = 1,
                     .defs = {{.end = 2}},
                     .errexit = true,
                     .ops = {{.head = FIELD(0, 1)},
                             {.head = FIELD(2, 1)},
                             {.kind = ACT_CALL, .background = true},
                             {.kind = ACT_CALL, .background = true}}};
  seen_t seen = {.status = {7, 0, 9}};
  shell_act_report_t report;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        !report.aborted && !report.status && report.peak_pending == 2 &&
        report.pending == 3);
  CHECK(seen.count == 3 && seen.workers[0] == 1 && seen.workers[1] == 2 &&
        seen.workers[2] == 2 && seen.masks[0] == 1 && seen.masks[2] == 3);
}

static void join_observes_child_failure_and_frees_a_slot(void) {
  act_program_t p = {.source = "work a",
                     .count = 6,
                     .ops = {{.head = FIELD(0, 4), .background = true},
                             {.kind = ACT_SAVE_JOB, .head = FIELD(5, 1)},
                             {.head = FIELD(0, 4), .background = true},
                             {.kind = ACT_WAIT, .words = 1, .count = 1},
                             {.head = FIELD(0, 4), .background = true},
                             {.kind = ACT_WAIT}},
                     .words = {{0}, {.bytes = FIELD(5, 1)}}};
  seen_t s = {.status = {7, 9, 13}};
  shell_act_report_t r;
  CHECK(act_analyze(&p, observe, &s, &r) == SHELL_DEP_OK && r.launches == 3 &&
        r.peak_pending == 2 && !r.pending && !r.status && s.masks[2] == 6);
  p.errexit = true;
  s = (seen_t){.status = {7, 9}};
  CHECK(act_analyze(&p, observe, &s, &r) == SHELL_DEP_OK && r.launches == 2 &&
        r.status == 7 && r.aborted && r.pending == 2);
}

static const shell_act_entry_t job_entry = {
    .clean_entry = true, .ordinary_bindings = true, .fixed_jobs = true};
static void background_and_wait_require_explicit_premises(void) {
  const char *s = "f(){ work \"$1\"; }; f a & f b & wait";
  seen_t seen = {.status = {3, 5}};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, strlen(s), &clean, observe, &seen, &report) ==
            SHELL_DEP_EUNMODELED &&
        !seen.count);
  CHECK(shell_act_analyze(s, strlen(s), &job_entry, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        report.launches == 2 && !report.pending && !report.status &&
        seen.workers[1] == 2);
  const char *bad[] = {"a && b & wait", "f(){ a & }; f", "if a; then b & fi",
                       "a | b & wait", "wait &"};
  for (unsigned i = 0; i < sizeof bad / sizeof *bad; ++i)
    CHECK(shell_act_analyze(bad[i], strlen(bad[i]), &job_entry, observe, &seen,
                            &report) != SHELL_DEP_OK);
}

static void actual_join_and_unknown_or_overwritten_handle(void) {
  const char *s = "render a & a=$!; render b & wait \"$a\"; render c & wait";
  seen_t seen = {.status = {9, 11, 13}};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, strlen(s), &job_entry, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        report.launches == 3 && report.peak_pending == 2 && !report.pending &&
        !report.status);
  s = "render a & a=$!; b=$a; render b & a=$!; wait \"$a\" \"$b\"";
  seen = (seen_t){.status = {7, 5}};
  CHECK(shell_act_analyze(s, strlen(s), &job_entry, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        report.status == 7 && !report.pending);
  const char *bad[] = {
      "render a & wait \"$unknown\"", "render a & wait 12",
      "render a & a=$!; wait; wait \"$a\"",
      "f(){ for x; do true; done; }; render a & x=$!; f A; wait \"$x\""};
  for (unsigned i = 0; i < sizeof bad / sizeof *bad; ++i) {
    seen = (seen_t){0};
    CHECK(shell_act_analyze(bad[i], strlen(bad[i]), &job_entry, observe, &seen,
                            &report) == SHELL_DEP_EUNMODELED);
  }
}

static void selected_peak_counts_unjoined_submissions(void) {
  st_policy_t *render = shape("render *");
  sg_act_form_t f = {.shape = render, .role = SG_ACT_JOB, .raw = 7};
  sg_act_rule_t rule = {.id = 68,
                        .forms = &f,
                        .count = 1,
                        .bound_pending = true,
                        .pending_limit = 2};
  const char *good = "render a & a=$!; render b & wait \"$a\"; render c & wait";
  const char *bad = "render a & render b & render c & wait";
  sg_act_result_t r = sg_act_evaluate(good, strlen(good), &job_entry, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.report.launches == 3 &&
        r.peak_selected == 2 && !r.pending_selected && !r.report.status);
  r = sg_act_evaluate(bad, strlen(bad), &job_entry, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.id == 68 &&
        r.finding == SG_ACT_JOB_LIMIT && r.peak_selected == 3 &&
        r.ordinal == 2 && !r.pending_selected);
  const char *repeated =
      "f(){ render \"$1\"; render \"$1\"; }; f a & f b & wait";
  r = sg_act_evaluate(repeated, strlen(repeated), &job_entry, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.report.requests == 4 &&
        r.peak_selected == 2);
  st_policy_free(render);
}

static void unjoined_worker_witness_is_the_parent_site(void) {
  st_policy_t *render = shape("render *");
  sg_act_form_t f = {.shape = render, .role = SG_ACT_JOB};
  sg_act_rule_t rule = {
      .id = 68, .forms = &f, .count = 1, .require_join = true};
  const char *s = "set -e; f(){ render \"$1\"; }; f a & false; wait";
  sg_act_result_t r = sg_act_evaluate(s, strlen(s), &job_entry, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.report.aborted &&
        r.finding == SG_ACT_MISSING_JOIN && r.site.length == 3 &&
        !memcmp(s + r.site.start, "f a", 3));
  s = "render a & render b & wait \"$!\"";
  r = sg_act_evaluate(s, strlen(s), &job_entry, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.pending_selected == 1 &&
        r.ordinal == 0);
  s = "render a & wait";
  r = sg_act_evaluate(s, strlen(s), &job_entry, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  st_policy_free(render);
}

static void only_success_creates_a_held_lock(void) {
  sg_act_order_t o = {0};
  shell_act_request_t r = {.source = "abca", .worker = 1};
  CHECK(sg_act_acquire(&o, &r, FIELD(0, 1), 0) == SHELL_DEP_OK && !o.used);
  CHECK(sg_act_acquire(&o, &r, FIELD(1, 1), 7) == SHELL_DEP_OK &&
        o.held[0] == 1 && o.used == 1);
  CHECK(sg_act_acquire(&o, &r, FIELD(2, 1), 0) == SHELL_DEP_OK &&
        o.held[0] == 5 && o.edges[1].held == 1);
  r.worker = 2;
  CHECK(sg_act_acquire(&o, &r, FIELD(3, 1), 0) == SHELL_DEP_OK &&
        o.count == 3 && o.held[1] == 1 && o.used == 2);
  r.worker = 1;
  CHECK(sg_act_acquire(&o, &r, FIELD(1, 1), 0) == SHELL_DEP_OK &&
        o.edges[2].held == 5 && o.edges[2].target == 2);
}

static void order_cycles_cannot_borrow_a_joined_worker(void) {
  sg_act_order_t o = {0};
  shell_act_request_t r = {.source = "abc"};
  unsigned other = 99;
  for (unsigned j = 0; j < 3; ++j) {
    r.worker = j + 1;
    r.ordinal = j * 2;
    CHECK(sg_act_acquire(&o, &r, FIELD(j, 1), 0) == SHELL_DEP_OK);
    ++r.ordinal;
    CHECK(sg_act_acquire(&o, &r, FIELD((j + 1) % 3, 1), 0) == SHELL_DEP_OK);
    CHECK(sg_act_closes_cycle(&o, 7, &other) == (j == 2));
  }
  CHECK(other == 1 || other == 3);
  CHECK(!sg_act_closes_cycle(&o, 6, &other));
  CHECK(!sg_act_closes_cycle(&o, 5, &other));
  CHECK(sg_act_acquire(&o, &r, FIELD(0, 1), 1) == SHELL_DEP_OK &&
        sg_act_closes_cycle(&o, 4, &other));
}

static sg_act_result_t job_proof(const char *s, const sg_act_rule_t *rule) {
  return sg_act_evaluate(s, strlen(s), &job_entry, rule);
}
static void concurrent_function_lock_order_uses_actual_arguments(void) {
  st_policy_t *acquire = shape("acquire *"), *work = shape("work");
  sg_act_form_t f[] = {{.shape = acquire, .role = SG_ACT_ACQUIRE, .key = 1},
                       {.shape = work}};
  sg_act_rule_t rule = {.forms = f, .count = 2, .lock_order = true, .id = 72};
  const char *good = "pair(){ acquire \"$1\" && acquire \"$2\" && work; }; "
                     "pair a b & pair a b & wait";
  const char *bad = "pair(){ acquire \"$1\" && acquire \"$2\" && work; }; pair "
                    "a b & pair b a & wait";
  const char *joined = "pair(){ acquire \"$1\" && acquire \"$2\" && work; }; "
                       "pair a b & wait; pair b a & wait";
  CHECK(job_proof(good, &rule).status == SG_EFFECT_NO_MATCH);
  sg_act_result_t r = job_proof(bad, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.finding == SG_ACT_LOCK_CYCLE &&
        r.ordinal == 4 && r.other_ordinal == 1 && r.report.launches == 2);
  CHECK(job_proof(joined, &rule).status == SG_EFFECT_NO_MATCH);
  f[0].raw = 7;
  r = job_proof(bad, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.report.requests == 2);
  st_policy_free(acquire);
  st_policy_free(work);
}

static void explicit_release_is_keyed_and_status_sensitive(void) {
  st_policy_t *ac = shape("ac *"), *rel = shape("rel *");
  sg_act_form_t f[] = {{.shape = ac, .role = SG_ACT_ACQUIRE, .key = 1},
                       {.shape = rel, .role = SG_ACT_RELEASE, .key = 1}};
  sg_act_rule_t rule = {.forms = f, .count = 2, .lock_order = true};
  const char *s = "f(){ ac a; rel a; ac b; }; g(){ ac b; ac a; }; f & g & wait";
  CHECK(job_proof(s, &rule).status == SG_EFFECT_NO_MATCH);
  f[1].raw = 1;
  CHECK(job_proof(s, &rule).finding == SG_ACT_LOCK_CYCLE);
  f[1].raw = 0;
  CHECK(job_proof("f(){ ac a; rel b; }; f & wait", &rule).finding ==
        SG_ACT_LOCK_OWNERSHIP);
  s = "f(){ ac a; ac b; rel b; rel a; }; g(){ ac b; ac a; }; f & g & wait";
  CHECK(job_proof(s, &rule).finding == SG_ACT_LOCK_CYCLE);
  st_policy_free(ac);
  st_policy_free(rel);
}

static void sibling_workers_cannot_spend_each_others_credits(void) {
  st_policy_t *save = shape("save *"), *pop = shape("undo *"),
              *prepare = shape("prepare"), *use = shape("use");
  sg_act_form_t f[] = {{.shape = save, .role = SG_ACT_SAVE, .key = 1},
                       {.shape = pop, .role = SG_ACT_RESTORE, .key = 1},
                       {.shape = prepare, .role = SG_ACT_PREPARE},
                       {.shape = use, .role = SG_ACT_USE}};
  sg_act_rule_t rule = {.forms = f, .count = 4, .lifo = true, .prepared = true};
  CHECK(job_proof("save A & undo A & wait", &rule).finding == SG_ACT_UNDERFLOW);
  CHECK(job_proof("prepare & use & wait", &rule).finding == SG_ACT_UNPREPARED);
  CHECK(job_proof("prepare; use & wait", &rule).finding == SG_ACT_UNPREPARED);
  const char *s = "f(){ save \"$1\"; prepare; use; undo \"$1\"; }; save A; f B "
                  "& f C & wait; undo A";
  sg_act_result_t r = job_proof(s, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.peak_saved == 1 &&
        r.report.launches == 2);
  st_policy_free(save);
  st_policy_free(pop);
  st_policy_free(prepare);
  st_policy_free(use);
}

static void negated_activation_observes_the_raw_request(void) {
  const char *s = "set -e; f(){ alpha; beta; }; ! f; gamma";
  seen_t seen = {.status = {17, 0, 9}};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, strlen(s), &clean, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 3 && seen.tested[0] && seen.tested[1] &&
        !seen.tested[2] && report.aborted && report.status == 9);
  s = "set -e; ! true";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &clean, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        !report.aborted && report.status == 1);
  st_policy_t *prep = shape("prepare"), *use = shape("activate");
  sg_act_form_t f[] = {{.shape = prep, .role = SG_ACT_PREPARE, .raw = 7},
                       {.shape = use, .role = SG_ACT_USE}};
  sg_act_rule_t rule = {.forms = f, .count = 2, .prepared = true};
  CHECK(evaluate("! prepare && activate", &rule).finding == SG_ACT_UNPREPARED);
  st_policy_free(prep);
  st_policy_free(use);
}

static void shifted_recursion_keeps_entry_and_restore_separate(void) {
  const char *s =
      "f(){ (( $# )) || return 0; alpha \"$1\"; shift; f \"$@\"; }; f A B C";
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, strlen(s), &clean, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 3 && report.calls == 4 && s[seen.arg[0]] == 'A' &&
        s[seen.arg[2]] == 'C');
  s = "f(){ shift 2 || alpha \"$1\"; }; f A";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &clean, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 1 && s[seen.arg[0]] == 'A');
  s = "f(){ if shift; then alpha \"$1\"; fi; beta \"$1\"; }; f A B";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &clean, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 2 && s[seen.arg[0]] == 'B' && seen.arg[1] == seen.arg[0]);
  s = "set -e; f(){ shift; alpha; }; f";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &clean, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        report.aborted && report.status == 1 && !seen.count);
}

static void set_replacement_does_not_mutate_iterator_snapshot(void) {
  const char *s =
      "f(){ for x; do set -- Z; alpha \"$x\"; done; beta \"$1\"; }; f A B";
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, strlen(s), &clean, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 3 && s[seen.arg[0]] == 'A' && s[seen.arg[1]] == 'B' &&
        s[seen.arg[2]] == 'Z');
  s = "f(){ shift; set -- \"$2\" \"$1\"; alpha \"$1\"; beta \"$2\"; }; f A B C";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &clean, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        s[seen.arg[0]] == 'C' && s[seen.arg[1]] == 'B');
  s = "f(){ set --; (( $# )) || return 13; }; f A";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &clean, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        report.status == 13);
  s = "f(){ set -e; }; f";
  CHECK(shell_act_analyze(s, strlen(s), &clean, observe, &seen, &report) ==
        SHELL_DEP_EUNMODELED);
}

static void only_complete_routes_supply_normal_and_exit_sets(void) {
  st_policy_t *a = shape("alpha"), *b = shape("beta");
  sg_act_form_t f[] = {
      {.shape = a, .raw = 0, .alternative = true, .other = 255},
      {.shape = b, .raw = 129}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  const char *s = "set -e; alpha; beta";
  sg_act_paths_t r = sg_act_paths(s, strlen(s), &clean, &rule);
  CHECK(r.complete && r.routes == 2 && r.min_requests == 1 &&
        r.max_requests == 2 && r.aborted[3] == (UINT64_C(1) << 63) &&
        r.aborted[2] == 2 && !r.normal[2]);
  s = "set -e; alpha && beta";
  r = sg_act_paths(s, strlen(s), &clean, &rule);
  CHECK(r.complete && !r.aborted[3] && r.normal[3] == (UINT64_C(1) << 63) &&
        r.aborted[2] == 2);
  s = "alpha && missing";
  r = sg_act_paths(s, strlen(s), &clean, &rule);
  CHECK(!r.complete && r.status == SG_EFFECT_UNKNOWN && !r.normal[3]);
  s = "alpha & beta & wait";
  r = sg_act_paths(s, strlen(s), &job_entry, &rule);
  CHECK(r.complete && r.peak_pending == 2 && r.normal[0] == 1 && r.routes == 2);
  rule.bound_pending = true;
  rule.pending_limit = 0;
  f[0].role = SG_ACT_JOB;
  r = sg_act_paths(s, strlen(s), &job_entry, &rule);
  CHECK(!r.complete && r.status == SG_EFFECT_MATCH && !r.normal[0] &&
        r.witness.finding == SG_ACT_JOB_LIMIT);
  st_policy_free(a);
  st_policy_free(b);
}

static void written_bytes_are_not_child_ownership(void) {
  act_jobs_t jobs = {0};
  const char *s = "p1p";
  unsigned token;
  CHECK(!act_lookup(&jobs, s, FIELD(0, 1)));
  CHECK(act_launch(&jobs, FIELD(0, 1), &token) == SHELL_DEP_OK &&
        act_save_job(&jobs, s, FIELD(0, 1), FIELD(0, 0)) == SHELL_DEP_OK);
  CHECK(act_store(&jobs, s,
                  (act_binding_t){.name = FIELD(2, 1), .value = FIELD(1, 1)}) ==
        SHELL_DEP_OK);
  CHECK(jobs.bindings == 1 &&
        act_select_job(&jobs, s, FIELD(0, 1), &token) == SHELL_DEP_EUNMODELED);
  CHECK(act_store(&jobs, s,
                  (act_binding_t){.name = FIELD(0, 1), .value = FIELD(1, 0)}) ==
        SHELL_DEP_OK);
  CHECK(act_lookup(&jobs, s, FIELD(2, 1))->value.length == 0 && jobs.live == 1);
}

static void named_fields_compose_with_vector_roles(void) {
  act_jobs_t t = {0};
  const char *s = "xABx";
  shell_source_span_t arg = FIELD(2, 1);
  act_word_t w[] = {{.role = ACT_NAMED, .bytes = FIELD(0, 1)},
                    {.role = ACT_VECTOR, .index = 1}};
  act_values_t v;
  shell_act_args_t a = {&arg, 1};
  CHECK(act_expand_bound(&t, s, w, 2, a, NULL, &v) == SHELL_DEP_EUNMODELED);
  CHECK(act_store(&t, s,
                  (act_binding_t){.name = FIELD(3, 1), .value = FIELD(1, 1)}) ==
        SHELL_DEP_OK);
  CHECK(act_expand_bound(&t, s, w, 2, a, NULL, &v) == SHELL_DEP_OK &&
        v.count == 2 && v.fields[0].start == 1 && v.fields[1].start == 2);
  unsigned token;
  CHECK(act_launch(&t, FIELD(1, 1), &token) == SHELL_DEP_OK &&
        act_save_job(&t, s, FIELD(0, 1), FIELD(0, 0)) == SHELL_DEP_OK);
  CHECK(act_expand_bound(&t, s, w, 2, a, NULL, &v) == SHELL_DEP_EUNMODELED);
}

static void scalar_copy_retains_incoming_binding_and_assignment_zero(void) {
  act_program_t p = {
      .source = "xyABq",
      .count = 5,
      .ops =
          {{.kind = ACT_ASSIGN, .head = FIELD(0, 1)},
           {.kind = ACT_ASSIGN, .head = FIELD(1, 1), .words = 1},
           {.kind = ACT_ASSIGN, .head = FIELD(0, 1), .words = 2},
           {.head = FIELD(4, 1), .words = 3, .count = 1, .incoming = ACT_AND},
           {.kind = ACT_ASSIGN, .head = FIELD(1, 1)}},
      .words = {{.bytes = FIELD(2, 1)},
                {.role = ACT_NAMED, .bytes = FIELD(0, 1)},
                {.bytes = FIELD(3, 1)},
                {.role = ACT_NAMED, .bytes = FIELD(1, 1)}}};
  seen_t seen = {.status = {13}};
  shell_act_report_t report;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.arg[0] == 2 && !report.status);
  p.ops[0].kind = ACT_FIXED;
  seen = (seen_t){0};
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_EUNMODELED &&
        !seen.count);
}

static void worker_state_keeps_parent_bytes_after_return(void) {
  act_program_t p = {
      .source = "xABq",
      .definitions = 1,
      .defs = {{.end = 3}},
      .entry = 3,
      .count = 6,
      .ops = {{.head = FIELD(3, 1), .count = 1},
              {.kind = ACT_ASSIGN, .head = FIELD(0, 1), .words = 1},
              {.head = FIELD(3, 1), .count = 1},
              {.kind = ACT_ASSIGN, .head = FIELD(0, 1), .words = 2},
              {.kind = ACT_CALL, .background = true},
              {.head = FIELD(3, 1), .count = 1}},
      .words = {{.role = ACT_NAMED, .bytes = FIELD(0, 1)},
                {.bytes = FIELD(2, 1)},
                {.bytes = FIELD(1, 1)}}};
  seen_t s = {0};
  shell_act_report_t report;
  CHECK(act_analyze(&p, observe, &s, &report) == SHELL_DEP_OK &&
        s.arg[0] == 1 && s.arg[1] == 2 && s.arg[2] == 1 && s.workers[0] == 1 &&
        !s.workers[2]);
  p.ops[4].background = false;
  s = (seen_t){0};
  CHECK(act_analyze(&p, observe, &s, &report) == SHELL_DEP_OK && s.arg[2] == 2);
}

static void zero_trip_preserves_previous_iterator(void) {
  act_program_t p = {
      .source = "xABq",
      .entry = 2,
      .definitions = 1,
      .defs = {{.end = 2}},
      .count = 5,
      .ops = {{.kind = ACT_FOR, .head = FIELD(0, 1), .end = 2},
              {.head = FIELD(3, 1), .count = 1},
              {.kind = ACT_ASSIGN, .head = FIELD(0, 1), .words = 1},
              {.kind = ACT_CALL, .words = 2, .count = 1},
              {.head = FIELD(3, 1), .count = 1}},
      .words = {{.role = ACT_NAMED, .bytes = FIELD(0, 1)},
                {.bytes = FIELD(1, 1)},
                {.bytes = FIELD(2, 1)}}};
  seen_t s = {0};
  shell_act_report_t r;
  CHECK(act_analyze(&p, observe, &s, &r) == SHELL_DEP_OK && s.count == 2 &&
        s.arg[0] == 2 && s.arg[1] == 2);
  p.ops[3].count = 0;
  s = (seen_t){0};
  CHECK(act_analyze(&p, observe, &s, &r) == SHELL_DEP_OK && s.count == 1 &&
        s.arg[0] == 1);
}

static void actual_scalar_overwrites_and_unresolved_reads(void) {
  const char *s = "x=A; y=$x; x=B; alpha \"$y\"; beta \"$x\"";
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, strlen(s), &clean, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 2 && s[seen.arg[0]] == 'A' && s[seen.arg[1]] == 'B');
  s = "f(){ x=\"$1\"; }; x=A; f B & wait; alpha \"$x\"";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &job_entry, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        s[seen.arg[0]] == 'A');
  s = "f(){ for x; do x=Z; alpha \"$x\"; done; }; f A B; beta \"$x\"";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &clean, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 3 && s[seen.arg[2]] == 'Z' && seen.arg[0] == seen.arg[2]);
  const char *bad[] = {"alpha \"$missing\"", "x=A worker",
                       "x=$(alpha)",         "x=~",
                       "x=A; x=$unknown",    "alpha & p=$!; p=12; wait \"$p\""};
  for (unsigned j = 0; j < sizeof bad / sizeof *bad; ++j) {
    seen = (seen_t){0};
    CHECK(shell_act_analyze(bad[j], strlen(bad[j]), &job_entry, observe, &seen,
                            &report) != SHELL_DEP_OK);
  }
}

static void local_unwind_preserves_interleaved_global_writes(void) {
  act_jobs_t t = {0};
  const char *s = "xyABC";
  act_binding_t v = {.name = FIELD(0, 1), .value = FIELD(2, 1)};
  CHECK(act_store(&t, s, v) == SHELL_DEP_OK);
  v.value.start = 3;
  CHECK(act_declare(&t, s, v, 1) == SHELL_DEP_OK &&
        act_declare(&t, s, v, 1) == SHELL_DEP_OK && t.bindings == 2);
  v.value.start = 4;
  CHECK(act_declare(&t, s, v, 2) == SHELL_DEP_OK);
  act_binding_t copy = *act_lookup(&t, s, v.name);
  copy.name = FIELD(1, 1);
  CHECK(act_store(&t, s, copy) == SHELL_DEP_OK &&
        act_lookup(&t, s, copy.name)->scope == 0);
  act_unbind(&t, 2);
  CHECK(act_lookup(&t, s, v.name)->value.start == 3);
  act_unbind(&t, 1);
  CHECK(act_lookup(&t, s, v.name)->value.start == 2 &&
        act_lookup(&t, s, copy.name)->value.start == 4);
}

static void local_source_changes_dynamic_not_caller_storage(void) {
  const char *s = "g(){ alpha \"$x\"; x=C; }; f(){ local x=\"$x\"; x=B; g; "
                  "beta \"$x\"; }; x=A; f; gamma \"$x\"";
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, strlen(s), &clean, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 3 && s[seen.arg[0]] == 'B' && s[seen.arg[1]] == 'C' &&
        s[seen.arg[2]] == 'A');
  s = "f(){ local x=\"$1\"; return 7; }; x=A; f B || alpha \"$x\"";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &clean, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        s[seen.arg[0]] == 'A');
  const char *bad[] = {"local x=A", "f(){ local IFS=X; }; f",
                       "f(){ local x; }; f", "f(){ local x=A y=B; }; f"};
  for (unsigned j = 0; j < sizeof bad / sizeof *bad; ++j)
    CHECK(shell_act_analyze(bad[j], strlen(bad[j]), &clean, observe, &seen,
                            &report) != SHELL_DEP_OK);
}

static void length_agreement_is_relation_specific(void) {
  const char *s = "x\xc3\xa9\xc3\xa9";
  act_jobs_t t = {0};
  unsigned char raw = 31;
  act_length_t q = {.name = FIELD(0, 1), .limit = 3, .op = ACT_LE};
  CHECK(
      act_store(&t, s, (act_binding_t){.name = q.name, .value = FIELD(1, 4)}) ==
      SHELL_DEP_OK);
  CHECK(act_length_test(&t, s, &q, SHELL_DEP_ENTRY_CHARACTERS_EITHER, &raw) ==
            SHELL_DEP_EUNMODELED &&
        raw == 31);
  CHECK(act_length_test(&t, s, &q, SHELL_DEP_ENTRY_CHARACTERS_UTF8, &raw) ==
            SHELL_DEP_OK &&
        !raw);
  CHECK(act_length_test(&t, s, &q, SHELL_DEP_ENTRY_CHARACTERS_C_POSIX, &raw) ==
            SHELL_DEP_OK &&
        raw == 1);
  q.op = ACT_EQ;
  CHECK(act_length_test(&t, s, &q, SHELL_DEP_ENTRY_CHARACTERS_EITHER, &raw) ==
            SHELL_DEP_OK &&
        raw);
  q.op = ACT_NE;
  CHECK(act_length_test(&t, s, &q, SHELL_DEP_ENTRY_CHARACTERS_EITHER, &raw) ==
            SHELL_DEP_OK &&
        !raw);
  CHECK(
      act_store(&t, s, (act_binding_t){.name = q.name, .value = FIELD(1, 1)}) ==
      SHELL_DEP_OK);
  CHECK(act_length_test(&t, s, &q, SHELL_DEP_ENTRY_CHARACTERS_UTF8, &raw) ==
        SHELL_DEP_EUNMODELED);
}

static void length_guard_preserves_raw_and_errexit(void) {
  act_program_t p = {.source = "x\xc3\xa9\xc3\xa9q",
                     .errexit = true,
                     .character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX,
                     .count = 3,
                     .ops = {{.kind = ACT_ASSIGN, .head = FIELD(0, 1)},
                             {.kind = ACT_LENGTH,
                              .head = FIELD(0, 1),
                              .count = 3,
                              .value = ACT_LE},
                             {.head = FIELD(5, 1), .incoming = ACT_AND}},
                     .words = {{.bytes = FIELD(1, 4)}}};
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        !seen.count && report.status == 1 && !report.aborted);
  p.ops[2].incoming = ACT_ALWAYS;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        report.aborted && report.status == 1);
  p.character_mode = SHELL_DEP_ENTRY_CHARACTERS_UTF8;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 1 && !report.status);
  p.character_mode = SHELL_DEP_ENTRY_CHARACTERS_EITHER;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_EUNMODELED &&
        seen.count == 1);
}

static void all_queries_share_entry_character_contract(void) {
  shell_act_entry_t e = clean;
  e.character_mode = 99;
  shell_act_report_t report;
  seen_t seen = {0};
  sg_act_rule_t rule = {0};
  CHECK(shell_act_analyze("true", 4, &e, observe, &seen, &report) ==
        SHELL_DEP_EUNMODELED);
  CHECK(sg_act_paths("true", 4, &e, &rule).status == SG_EFFECT_UNKNOWN);
  CHECK(sg_act_evaluate("true", 4, &e, &rule).status == SG_EFFECT_UNKNOWN);
  act_program_t p;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_UTF8;
  CHECK(act_prepare("true", 4, &e, &p) == SHELL_DEP_OK &&
        p.character_mode == e.character_mode);
  CHECK(act_prepare("alpha & wait", 12, &e, &p) == SHELL_DEP_EUNMODELED);
}

static void effective_locale_is_scope_sensitive(void) {
  act_program_t p = {
      .source = "ab",
      .character_mode = SHELL_DEP_ENTRY_CHARACTERS_UTF8,
      .entry = 2,
      .definitions = 1,
      .defs = {{.end = 2}},
      .count = 4,
      .ops = {{.kind = ACT_LOCALE, .value = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX},
              {.head = FIELD(0, 1)},
              {.kind = ACT_CALL, .background = true},
              {.head = FIELD(1, 1)}}};
  seen_t seen = {0};
  shell_act_report_t r;
  CHECK(act_analyze(&p, observe, &seen, &r) == SHELL_DEP_OK &&
        seen.count == 2 &&
        seen.modes[0] == SHELL_DEP_ENTRY_CHARACTERS_C_POSIX &&
        seen.modes[1] == SHELL_DEP_ENTRY_CHARACTERS_UTF8);
  seen = (seen_t){0};
  p.ops[2].background = false;
  CHECK(act_analyze(&p, observe, &seen, &r) == SHELL_DEP_OK &&
        seen.modes[1] == SHELL_DEP_ENTRY_CHARACTERS_C_POSIX);
}

static void multibyte_assignment_is_one_exact_field(void) {
  const char *s = "s=éé; x=$s; alpha \"$x\"";
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, strlen(s), &clean, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 1 && !memcmp(s + seen.arg[0], "éé", 4));
  const char *bad[] = {"s=é$missing; alpha \"$s\"", "s=é*; alpha \"$s\"",
                       "s=\xc3; alpha \"$s\"", "s=é:~; alpha \"$s\""};
  for (unsigned i = 0; i < sizeof bad / sizeof *bad; ++i)
    CHECK(shell_act_analyze(bad[i], strlen(bad[i]), &clean, observe, &seen,
                            &report) != SHELL_DEP_OK);
}

static void locale_setup_is_explicit_and_scoped(void) {
  const char *s = "f(){ LC_ALL=C; alpha; }; f & wait; beta";
  seen_t seen = {0};
  shell_act_report_t report;
  shell_act_entry_t e = job_entry;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_UTF8;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_EUNMODELED &&
        !seen.count);
  e.mutable_locale = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.modes[0] == SHELL_DEP_ENTRY_CHARACTERS_C_POSIX &&
        seen.modes[1] == SHELL_DEP_ENTRY_CHARACTERS_UTF8);
  s = "LC_ALL=POSIX; alpha; LC_ALL=C.UTF-8; beta";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.modes[0] != seen.modes[1]);
  const char *bad[] = {"LC_ALL=", "LC_ALL=missing", "LC_ALL=C alpha",
                       "LC_ALL=$x", "LC_ALL=$!"};
  for (unsigned j = 0; j < sizeof bad / sizeof *bad; ++j)
    CHECK(shell_act_analyze(bad[j], strlen(bad[j]), &e, observe, &seen,
                            &report) != SHELL_DEP_OK);
}

static void locale_guard_qualifies_actual_request_count(void) {
  shell_act_entry_t e = clean;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_UTF8;
  e.mutable_locale = true;
  const char *s = "s=éé; LC_ALL=C; (( ${#s} <= 3 )) && label \"$s\"";
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        !seen.count && report.status == 1);
  s = "s=éé; (( ${#s} <= 3 )) && label \"$s\"";
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 1 && !report.status);
  CHECK(shell_act_analyze(s, strlen(s), &clean, observe, &seen, &report) ==
        SHELL_DEP_EUNMODELED);
  const char *bad[] = {"s=A; (( ${#s} <= i++ ))", "s=A; (( ${#s} <= 03 ))",
                       "(( ${#missing} == 0 ))", "s=A; (( ${#s} <= 1 + 1 ))"};
  for (unsigned j = 0; j < sizeof bad / sizeof *bad; ++j)
    CHECK(shell_act_analyze(bad[j], strlen(bad[j]), &e, observe, &seen,
                            &report) != SHELL_DEP_OK);
}

static void byte_cap_is_not_a_character_cap(void) {
  st_policy_t *label = shape("label *");
  sg_act_form_t form = {.shape = label, .role = SG_ACT_PAYLOAD, .key = 1};
  sg_act_rule_t rule = {.forms = &form,
                        .count = 1,
                        .id = 54,
                        .bound_payload = true,
                        .payload_limit = 3};
  shell_act_entry_t e = clean;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_UTF8;
  e.mutable_locale = true;
  const char *good = "s=éé; LC_ALL=C; (( ${#s} <= 3 )) && label \"$s\"";
  const char *bad = "s=éé; (( ${#s} <= 3 )) && label \"$s\"";
  sg_act_result_t r = sg_act_evaluate(good, strlen(good), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && !r.payloads && r.report.status == 1);
  r = sg_act_evaluate(bad, strlen(bad), &e, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.finding == SG_ACT_PAYLOAD_LIMIT &&
        r.largest_payload == 4 && r.id == 54);
  rule.payload_limit = 4;
  CHECK(sg_act_paths(bad, strlen(bad), &e, &rule).status == SG_EFFECT_NO_MATCH);
  e.mutable_locale = false;
  CHECK(sg_act_paths(good, strlen(good), &e, &rule).status ==
        SG_EFFECT_UNKNOWN);
  st_policy_free(label);
}

static void action_decoder_preserves_two_expansion_times(void) {
  const char *a = "\"receipt $id\"", *b = "'receipt \"$id\"'";
  act_action_t plan;
  CHECK(act_action_decode(a, FIELD(0, strlen(a)), &plan) &&
        plan.kind == ACT_EXIT_CAPTURE && plan.name.length == 2 &&
        !memcmp(a + plan.command.start, "receipt", 7));
  CHECK(act_action_decode(b, FIELD(0, strlen(b)), &plan) &&
        plan.kind == ACT_EXIT_LOOKUP && !memcmp(b + plan.name.start, "id", 2));
  const char *bad[] = {"'receipt $id'",          "\"receipt $id; next\"",
                       "'receipt \"$id\" more'", "\"receipt $!\"",
                       "'eval \"$id\"'",         "'receipt \"$x\"; other'"};
  for (unsigned j = 0; j < sizeof bad / sizeof *bad; ++j)
    CHECK(!act_action_decode(bad[j], FIELD(0, strlen(bad[j])), &plan));
}

static void registered_value_is_a_snapshot_not_a_live_slot(void) {
  const char *s = "idA B";
  act_jobs_t t = {0};
  act_action_t action = {.name = FIELD(0, 2), .kind = ACT_EXIT_CAPTURE};
  act_registration_t early, late;
  CHECK(act_register(&t, s, &action, &early) == SHELL_DEP_EUNMODELED);
  act_binding_t b = {.name = action.name, .value = FIELD(2, 1)};
  CHECK(act_store(&t, s, b) == SHELL_DEP_OK &&
        act_register(&t, s, &action, &early) == SHELL_DEP_OK);
  action.kind = ACT_EXIT_LOOKUP;
  CHECK(act_register(&t, s, &action, &late) == SHELL_DEP_OK);
  b.value.length = 3;
  CHECK(act_store(&t, s, b) == SHELL_DEP_OK);
  shell_source_span_t field;
  CHECK(act_exit_field(&t, s, &early, &field) == SHELL_DEP_OK &&
        field.length == 1);
  CHECK(act_exit_field(&t, s, &late, &field) == SHELL_DEP_OK &&
        field.length == 3 && late.registered.length == 1);
  action.kind = ACT_EXIT_CAPTURE;
  CHECK(act_register(&t, s, &action, &early) == SHELL_DEP_EUNMODELED &&
        early.registered.length == 1);
}

static void typed_exit_dispatch_does_not_replace_script_status(void) {
  act_program_t p = {
      .source = "xABr",
      .count = 4,
      .ops = {{.kind = ACT_ASSIGN, .head = FIELD(0, 1)},
              {.kind = ACT_TRAP,
               .value = ACT_EXIT_CAPTURE,
               .words = 1,
               .head = FIELD(3, 1)},
              {.kind = ACT_ASSIGN, .head = FIELD(0, 1), .words = 2},
              {.kind = ACT_FIXED, .value = 19}},
      .words = {{.bytes = FIELD(1, 1)},
                {.bytes = FIELD(0, 1)},
                {.bytes = FIELD(2, 1)}}};
  seen_t seen = {.status = {7}};
  shell_act_report_t report;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 1 && seen.arg[0] == 1 && report.action_ran &&
        report.before_action == 19 && report.action_raw == 7 &&
        report.status == 19);
  p.ops[1].value = ACT_EXIT_LOOKUP;
  seen = (seen_t){0};
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.arg[0] == 2 && report.status == 19);
}

static const char early_action[] = "id=A; trap \"receipt $id\" EXIT; id=B";
static const char late_action[] = "id=A; trap 'receipt \"$id\"' EXIT; id=B";
static const shell_act_entry_t exit_entry = {
    .clean_entry = true, .ordinary_bindings = true, .exit_actions = true};
static void only_reached_registrations_schedule_one_request(void) {
  seen_t seen = {.status = {9}};
  shell_act_report_t report;
  CHECK(shell_act_analyze(early_action, strlen(early_action), &clean, observe,
                          &seen, &report) == SHELL_DEP_EUNMODELED &&
        !seen.count);
  CHECK(shell_act_analyze(early_action, strlen(early_action), &exit_entry,
                          observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 1 && early_action[seen.arg[0]] == 'A' &&
        report.action_ran && !report.status && report.action_raw == 9);
  seen = (seen_t){0};
  CHECK(shell_act_analyze(late_action, strlen(late_action), &exit_entry,
                          observe, &seen, &report) == SHELL_DEP_OK &&
        late_action[seen.arg[0]] == 'B');
  const char *bad[] = {"id='a b'; trap \"receipt $id\" EXIT",
                       "trap \"receipt $unknown\" EXIT",
                       "trap 'receipt \"$id\"' TERM",
                       "receipt(){ true; }; id=A; trap \"receipt $id\" EXIT",
                       "trap 'receipt \"$id\"; true' EXIT"};
  for (unsigned j = 0; j < sizeof bad / sizeof *bad; ++j)
    CHECK(shell_act_analyze(bad[j], strlen(bad[j]), &exit_entry, observe, &seen,
                            &report) != SHELL_DEP_OK);
}

static void receipt_policy_checks_registration_time_not_value_equality(void) {
  st_policy_t *receipt = shape("receipt *");
  sg_act_form_t f = {.shape = receipt, .role = SG_ACT_EXIT_FIELD, .key = 1};
  sg_act_rule_t rule = {.forms = &f,
                        .count = 1,
                        .id = 42,
                        .require_exit_capture = true,
                        .exit_name = "id",
                        .exit_name_length = 2};
  sg_act_result_t r =
      sg_act_evaluate(early_action, strlen(early_action), &exit_entry, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.report.action_ran);
  r = sg_act_evaluate(late_action, strlen(late_action), &exit_entry, &rule);
  CHECK(r.finding == SG_ACT_EXIT_BINDING && r.status == SG_EFFECT_MATCH &&
        r.id == 42);
  const char *same = "id=A; trap 'receipt \"$id\"' EXIT; id=A";
  CHECK(sg_act_paths(same, strlen(same), &exit_entry, &rule).witness.finding ==
        SG_ACT_EXIT_BINDING);
  const char *ordinary = "id=A; receipt \"$id\"";
  CHECK(
      sg_act_evaluate(ordinary, strlen(ordinary), &exit_entry, &rule).finding ==
      SG_ACT_EXIT_MISSING);
  rule.exit_name = "xx";
  CHECK(sg_act_evaluate(early_action, strlen(early_action), &exit_entry, &rule)
            .finding == SG_ACT_EXIT_BINDING);
  st_policy_free(receipt);
}

static void only_the_final_reached_exit_disposition_runs(void) {
  const char *s = "id=A; trap \"receipt $id\" EXIT; id=B; trap \"receipt $id\" "
                  "EXIT; false && trap - EXIT";
  seen_t seen = {0};
  shell_act_report_t r;
  CHECK(shell_act_analyze(s, strlen(s), &exit_entry, observe, &seen, &r) ==
            SHELL_DEP_OK &&
        seen.count == 1 && s[seen.arg[0]] == 'B' && r.action_writes == 2 &&
        r.status == 1);
  s = "id=A; trap \"receipt $id\" EXIT; trap '' EXIT";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &exit_entry, observe, &seen, &r) ==
            SHELL_DEP_OK &&
        !seen.count && !r.action_ran && r.action_ignored);
  s = "trap '' EXIT; trap - EXIT";
  CHECK(shell_act_analyze(s, strlen(s), &exit_entry, observe, &seen, &r) ==
            SHELL_DEP_OK &&
        !r.action_ignored && !r.action_ran && r.action_writes == 2);
}

static void
action_raw_failure_does_not_replace_a_normal_exit_unconditionally(void) {
  const char *s = "set -e; id=A; trap 'receipt \"$id\"' EXIT; alpha; id=B";
  shell_act_report_t r;
  seen_t seen = {.status = {17, 9}};
  CHECK(shell_act_analyze(s, strlen(s), &exit_entry, observe, &seen, &r) ==
            SHELL_DEP_OK &&
        r.aborted && r.before_action == 17 && r.action_raw == 9 &&
        r.status == 9 && s[seen.arg[1]] == 'A');
  seen = (seen_t){.status = {17, 0}};
  CHECK(shell_act_analyze(s, strlen(s), &exit_entry, observe, &seen, &r) ==
            SHELL_DEP_OK &&
        r.status == 17 && r.before_action == 17);
  s = "set -e; id=A; trap \"receipt $id\" EXIT; false && alpha";
  seen = (seen_t){.status = {7}};
  CHECK(shell_act_analyze(s, strlen(s), &exit_entry, observe, &seen, &r) ==
            SHELL_DEP_OK &&
        r.status == 7 && r.before_action == 1 && r.aborted);
  s = "id=A; trap \"receipt $id\" EXIT; false";
  seen = (seen_t){.status = {7}};
  CHECK(shell_act_analyze(s, strlen(s), &exit_entry, observe, &seen, &r) ==
            SHELL_DEP_OK &&
        r.status == 1 && !r.aborted && r.action_raw == 7);
}

static void deferred_action_uses_ordinary_post_unwind_scope(void) {
  const char *s = "f(){ local id=B; trap 'receipt \"$id\"' EXIT; }; id=A; f";
  seen_t seen = {0};
  shell_act_report_t r;
  CHECK(shell_act_analyze(s, strlen(s), &exit_entry, observe, &seen, &r) ==
            SHELL_DEP_OK &&
        seen.count == 1 && s[seen.arg[0]] == 'A' && r.action_ran);
  s = "f(){ local id=B; trap \"receipt $id\" EXIT; return 3; }; id=A; f";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &exit_entry, observe, &seen, &r) ==
            SHELL_DEP_OK &&
        s[seen.arg[0]] == 'B' && r.status == 3);
  s = "set -e; f(){ local id=B; trap 'receipt \"$id\"' EXIT; false; }; id=A; f";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &exit_entry, observe, &seen, &r) ==
            SHELL_DEP_OK &&
        s[seen.arg[0]] == 'A' && r.aborted);
  s = "f(){ local id=B; trap 'receipt \"$id\"' EXIT; }; f";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &exit_entry, observe, &seen, &r) ==
            SHELL_DEP_EUNMODELED &&
        !seen.count);
}

static void explicit_exit_sees_the_exiting_function(void) {
  const char *s =
      "f(){ local id=B; exit 7; }; id=A; trap 'receipt \"$id\"' EXIT; f; id=C";
  shell_act_report_t report;
  seen_t seen = {.status = {9}};
  CHECK(shell_act_analyze(s, strlen(s), &exit_entry, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        s[seen.arg[0]] == 'B' && seen.depth[0] == 1 && report.explicit_exit &&
        report.status == 7 && report.action_raw == 9);
  s = "id=A; trap \"receipt $id\" EXIT; false; exit; id=C";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &exit_entry, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        report.explicit_exit && report.status == 1);
  s = "f(){ exit 19; }; f & wait \"$!\"";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &job_entry, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        !report.explicit_exit && report.status == 19);
}

static void submitted_key_and_action_status_are_independent(void) {
  st_policy_t *p = shape("receipt *");
  sg_act_form_t f = {.shape = p, .role = SG_ACT_EXIT_FIELD, .key = 1, .raw = 7};
  sg_act_rule_t rule = {.forms = &f,
                        .count = 1,
                        .require_exit_capture = true,
                        .exit_name = "id",
                        .exit_name_length = 2,
                        .expected_exit = "A",
                        .expected_length = 1,
                        .require_exit_success = true};
  sg_act_result_t r =
      sg_act_evaluate(early_action, strlen(early_action), &exit_entry, &rule);
  CHECK(r.finding == SG_ACT_EXIT_FAILED && r.report.status == 0 &&
        r.report.action_raw == 7);
  f.raw = 0;
  f.alternative = true;
  f.other = 4;
  sg_act_paths_t paths =
      sg_act_paths(early_action, strlen(early_action), &exit_entry, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH && paths.routes == 2 &&
        paths.witness.finding == SG_ACT_EXIT_FAILED);
  const char *s = "id=A; id=B; trap \"receipt $id\" EXIT";
  f.alternative = false;
  CHECK(sg_act_evaluate(s, strlen(s), &exit_entry, &rule).finding ==
        SG_ACT_EXIT_VALUE);
  st_policy_free(p);
}

static void descriptor_spellings_are_not_descriptor_duplicates(void) {
  act_jobs_t jobs = {.pipe = {.writers = 1, .issued = 1}};
  unsigned token;
  const char *s = "xy1";
  CHECK(act_writer_bind(&jobs, s, FIELD(0, 1), 1) == SHELL_DEP_OK &&
        act_writer_bind(&jobs, s, FIELD(1, 1), 1) == SHELL_DEP_OK &&
        jobs.pipe.writers == 1);
  CHECK(act_writer_select(&jobs, s, FIELD(1, 1), &token) == SHELL_DEP_OK &&
        token == 1);
  CHECK(act_store(&jobs, s,
                  (act_binding_t){.name = FIELD(0, 1), .value = FIELD(2, 1)}) ==
        SHELL_DEP_OK);
  CHECK(act_writer_select(&jobs, s, FIELD(0, 1), &token) ==
            SHELL_DEP_EUNMODELED &&
        jobs.pipe.writers == 1);
  CHECK(act_select_job(&jobs, s, FIELD(1, 1), &token) == SHELL_DEP_EUNMODELED);
}

static void closing_the_original_leaves_duplicated_writers(void) {
  act_jobs_t jobs = {.pipe = {.issued = 1, .writers = 1}};
  const char *s = "abcd";
  CHECK(act_writer_bind(&jobs, s, FIELD(0, 1), 1) == SHELL_DEP_OK &&
        act_writer_bind(&jobs, s, FIELD(1, 1), 1) == SHELL_DEP_OK);
  CHECK(act_writer_duplicate(&jobs, s, FIELD(2, 1), FIELD(0, 1), false) ==
            SHELL_DEP_OK &&
        jobs.pipe.writers == 3);
  CHECK(act_writer_close(&jobs, s, FIELD(1, 1)) == SHELL_DEP_OK &&
        jobs.pipe.writers == 2);
  CHECK(act_writer_close(&jobs, s, FIELD(0, 1)) == SHELL_DEP_EUNMODELED);
  CHECK(act_writer_duplicate(&jobs, s, FIELD(3, 1), FIELD(2, 1), true) ==
            SHELL_DEP_OK &&
        jobs.pipe.writers == 4);
  CHECK(act_writer_duplicate(&jobs, s, FIELD(3, 1), FIELD(3, 1), false) ==
            SHELL_DEP_OK &&
        jobs.pipe.writers == 12);
  CHECK(act_writer_close(&jobs, s, FIELD(3, 1)) == SHELL_DEP_OK &&
        jobs.pipe.writers == 4);
}

static void named_drain_pid_is_not_the_latest_other_launch(void) {
  act_jobs_t state = {0};
  const char *s = "C_PIDpQ_PIDf";
  unsigned t;
  CHECK(act_drain_start(&state, FIELD(0, 1), FIELD(0, 5), 9) == SHELL_DEP_OK &&
        state.pipe.child == 1 && state.live == 1 && !state.completed);
  CHECK(act_launch(&state, FIELD(5, 1), &t) == SHELL_DEP_OK && t == 2);
  CHECK(act_drain_capture(&state, s, FIELD(5, 1), FIELD(6, 5)) ==
        SHELL_DEP_EUNMODELED);
  CHECK(act_drain_capture(&state, s, FIELD(5, 1), FIELD(0, 5)) ==
            SHELL_DEP_OK &&
        act_select_job(&state, s, FIELD(5, 1), &t) == SHELL_DEP_OK && t == 1);
  CHECK(act_writer_bind(&state, s, FIELD(11, 1), 1) == SHELL_DEP_OK &&
        act_writer_close(&state, s, FIELD(11, 1)) == SHELL_DEP_OK);
  CHECK(act_drain_capture(&state, s, FIELD(5, 1), FIELD(0, 5)) ==
            SHELL_DEP_EUNMODELED &&
        act_select_job(&state, s, FIELD(5, 1), &t) == SHELL_DEP_OK);
  CHECK(act_drain_start(&state, FIELD(0, 1), FIELD(0, 5), 0) ==
        SHELL_DEP_EUNMODELED);
}

static void writer_blocks_only_waits_selecting_its_reader(void) {
  act_jobs_t t = {0};
  const char *s = "C_PIDpfa";
  act_completion_t result;
  unsigned token;
  CHECK(act_drain_start(&t, FIELD(0, 1), FIELD(0, 5), 17) == SHELL_DEP_OK);
  CHECK(act_drain_capture(&t, s, FIELD(5, 1), FIELD(0, 5)) == SHELL_DEP_OK);
  CHECK(act_launch(&t, FIELD(7, 1), &token) == SHELL_DEP_OK &&
        act_finish(&t, token, 8) == SHELL_DEP_OK);
  CHECK(act_save_job(&t, s, FIELD(7, 1), FIELD(0, 0)) == SHELL_DEP_OK);
  shell_source_span_t selectors[] = {FIELD(7, 1), FIELD(5, 1)};
  CHECK(act_wait_boundary(&t, s, NULL, 0, &result) == SHELL_DEP_OK &&
        result.reason == ACT_BLOCKED && t.live == 3);
  CHECK(act_wait_boundary(&t, s, selectors, 2, &result) == SHELL_DEP_OK &&
        result.reason == ACT_BLOCKED && t.live == 1 && t.completed == 2);
  CHECK(act_writer_bind(&t, s, FIELD(6, 1), 1) == SHELL_DEP_OK &&
        act_writer_close(&t, s, FIELD(6, 1)) == SHELL_DEP_OK);
  CHECK(act_wait_boundary(&t, s, selectors + 1, 1, &result) == SHELL_DEP_OK &&
        result.reason == ACT_FALLTHROUGH && result.byte == 17 && !t.live);
}

static void no_request_after_a_blocked_barrier(void) {
  act_program_t p = {
      .source = "C drain wait later",
      .coprocess = FIELD(0, 1),
      .count = 3,
      .ops = {{.kind = ACT_DRAIN, .head = FIELD(2, 5), .site = FIELD(0, 7)},
              {.kind = ACT_WAIT, .site = FIELD(8, 4)},
              {.head = FIELD(13, 5)}}};
  seen_t seen = {.status = {9}};
  shell_act_report_t r;
  CHECK(act_analyze(&p, observe, &seen, &r) == SHELL_DEP_OK && r.blocked &&
        r.wait_site.start == 8 && r.pending == 1 && r.writers == 1 &&
        seen.count == 1 && seen.workers[0] == 1);
  p.count = 1;
  seen = (seen_t){.status = {9}};
  CHECK(act_analyze(&p, observe, &seen, &r) == SHELL_DEP_OK && !r.blocked &&
        !r.status && r.pending == 1);
}

static void only_released_drain_supplies_raw_wait_byte(void) {
  act_program_t p = {
      .source = "C_PIDpfdrain",
      .coprocess = FIELD(0, 1),
      .count = 5,
      .ops = {{.kind = ACT_DRAIN, .head = FIELD(7, 5)},
              {.kind = ACT_ASSIGN, .head = FIELD(5, 1)},
              {.kind = ACT_WRITER, .head = FIELD(6, 1), .words = 1},
              {.kind = ACT_CLOSE_WRITER, .head = FIELD(6, 1)},
              {.kind = ACT_WAIT, .words = 2, .count = 1}},
      .words = {{.role = ACT_NAMED, .bytes = FIELD(0, 5)},
                {.bytes = FIELD(0, 1)},
                {.bytes = FIELD(5, 1)}}};
  seen_t seen = {.status = {23}};
  shell_act_report_t report;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        !report.blocked && report.status == 23 && !report.writers &&
        !report.pending);
  act_op_t op = p.ops[3];
  p.ops[3] = p.ops[4];
  p.ops[4] = op;
  seen = (seen_t){.status = {23}};
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        report.blocked && report.writers == 1 && report.pending == 1 &&
        report.steps == 4);
}

static void drain_contract_cannot_be_borrowed_by_regular_requests(void) {
  st_policy_t *p = shape("sink");
  sg_act_form_t f = {.shape = p, .role = SG_ACT_DRAIN, .raw = 7};
  shell_act_request_t r = {
      .source = "sink", .command = FIELD(0, 4), .drain = true, .worker = 1};
  sg_act_selection_t selected;
  CHECK(sg_act_select(&r, &f, 1, &selected) == SHELL_DEP_OK &&
        selected.raw == 7);
  r.drain = false;
  CHECK(sg_act_select(&r, &f, 1, &selected) == SHELL_DEP_EUNMODELED);
  r.drain = true;
  f.role = SG_ACT_OTHER;
  CHECK(sg_act_select(&r, &f, 1, &selected) == SHELL_DEP_EUNMODELED);
  f.role = SG_ACT_JOB;
  CHECK(sg_act_select(&r, &f, 1, &selected) == SHELL_DEP_EUNMODELED);
  st_policy_free(p);
}

static void drain_owner_rejects_trailing_or_nested_requests(void) {
  const char *scripts[] = {
      "coproc C { drain 'a b'; }; wait",    "coproc C { first; second; }; wait",
      "coproc C { first | second; }; wait", "coproc C { first; } >out; wait",
      "coproc C { drain \"$x\"; }; wait",   "coproc C { true; }; wait"};
  for (unsigned j = 0; j < sizeof scripts / sizeof *scripts; ++j) {
    const char *s = scripts[j];
    shell_loop_span_t spans[2];
    size_t n;
    bool doc;
    CHECK(shell_tokenizer_analysis_spans(s, strlen(s), spans, 2, &n, &doc,
                                         true) == SHELL_OK &&
          n == 1);
    act_drain_header_t h;
    shell_dep_error_t st = act_drain_header(s, 0, strlen(s), spans, &h);
    if (!j)
      CHECK(st == SHELL_DEP_OK && h.name.length == 1 && h.child.count == 1 &&
            h.child.words[0].bytes.length == 3 && !strcmp(s + h.next, "wait"));
    else
      CHECK(st != SHELL_DEP_OK);
  }
}

static void writer_role_is_exact_and_name_bound(void) {
  const char *cases[] = {"C fd=${C[1]}; wait", "C exec {fd}>&-; wait",
                         "C fd=${C[0]}",       "C fd=${X[1]}",
                         "C fd=${C[1]}x",      "C exec {fd}>&- >out",
                         "C C_PID=${C[1]}",    "C exec {fd}>&- &"};
  for (unsigned j = 0; j < sizeof cases / sizeof *cases; ++j) {
    const char *s = cases[j];
    act_op_t op;
    unsigned after;
    shell_dep_error_t st =
        act_writer_statement(s, 2, strlen(s), FIELD(0, 1), &op, &after);
    if (j < 2)
      CHECK(st == SHELL_DEP_OK &&
            op.kind == (j ? ACT_CLOSE_WRITER : ACT_WRITER) &&
            !strcmp(s + after, "wait"));
    else
      CHECK(st != SHELL_DEP_OK);
  }
}

static const char released_source[] =
    "coproc C { drain; }; p=$C_PID; fd=${C[1]}; exec {fd}>&-; wait \"$p\"";
static const char blocked_source[] =
    "coproc C { drain; }; p=$C_PID; fd=${C[1]}; wait \"$p\"; exec {fd}>&-";
static const shell_act_entry_t drain_entry = {.clean_entry = true,
                                              .ordinary_bindings = true,
                                              .fixed_jobs = true,
                                              .fixed_drain = true};
static sg_act_result_t drain_proof(const char *s, const sg_act_rule_t *rule) {
  return sg_act_evaluate(s, strlen(s), &drain_entry, rule);
}
static void only_closure_before_the_join_releases_the_reader(void) {
  st_policy_t *p = shape("drain");
  sg_act_form_t f = {.shape = p, .role = SG_ACT_DRAIN, .raw = 17};
  sg_act_rule_t rule = {
      .id = 71, .forms = &f, .count = 1, .close_before_join = true};
  sg_act_result_t r = drain_proof(released_source, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.report.status == 17 &&
        !r.report.pending && !r.report.writers && !r.report.blocked);
  r = drain_proof(blocked_source, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.finding == SG_ACT_RETAINED_WRITER &&
        r.report.blocked && r.report.pending == 1 && r.report.writers == 1 &&
        !memcmp(blocked_source + r.site.start, "wait", 4));
  CHECK(job_proof(released_source, &rule).status == SG_EFFECT_UNKNOWN);
  sg_act_paths_t paths =
      sg_act_paths(blocked_source, strlen(blocked_source), &drain_entry, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH && !paths.complete &&
        !paths.normal[0] && paths.witness.report.blocked);
  f.role = SG_ACT_OTHER;
  CHECK(drain_proof(released_source, &rule).status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void named_descriptor_duplicates_need_their_own_close(void) {
  st_policy_t *p = shape("drain");
  sg_act_form_t f = {.shape = p, .role = SG_ACT_DRAIN};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .close_before_join = true};
  const char *s = "coproc C { drain; }; p=$C_PID; fd=${C[1]}; exec "
                  "{copy}>&\"$fd\"; exec {fd}>&-; wait \"$p\"";
  sg_act_result_t r = drain_proof(s, &rule);
  CHECK(r.finding == SG_ACT_RETAINED_WRITER && r.report.writers == 1);
  s = "coproc C { drain; }; fd=${C[1]}; exec {copy}>&\"$fd\"; exec {fd}>&-; "
      "exec {copy}>&-; wait";
  CHECK(drain_proof(s, &rule).status == SG_EFFECT_NO_MATCH);
  s = "coproc C { drain; }; fd=${C[1]}; exec {copy}>&\"$fd\"-; exec {copy}>&-; "
      "wait";
  CHECK(drain_proof(s, &rule).status == SG_EFFECT_NO_MATCH);
  s = "coproc C { drain; }; fd=${C[1]}; copy=$fd; exec {copy}>&-; wait";
  CHECK(drain_proof(s, &rule).status == SG_EFFECT_NO_MATCH);
  st_policy_free(p);
}

static void fixed_writer_replacement_retires_only_the_destination(void) {
  st_policy_t *p = shape("drain");
  sg_act_form_t f = {.shape = p, .role = SG_ACT_DRAIN};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .close_before_join = true};
  const char *s = "coproc C { drain; }; fd=${C[1]}; exec 8>&\"$fd\"; exec "
                  "9>&8; exec 8>&\"$fd\"; exec {fd}>&-; exec 8>&-; wait";
  sg_act_result_t r = drain_proof(s, &rule);
  CHECK(r.finding == SG_ACT_RETAINED_WRITER && r.report.writers == 1);
  s = "coproc C { drain; }; fd=${C[1]}; exec 8>&\"$fd\"; exec 9>&8-; exec "
      "9>&9; exec {fd}>&-; exec 9>&-; wait";
  CHECK(drain_proof(s, &rule).status == SG_EFFECT_NO_MATCH);
  s = "coproc C { drain; }; fd=${C[1]}; exec 2>&\"$fd\"; wait";
  CHECK(drain_proof(s, &rule).status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void forced_wait_uses_the_same_ownership_boundary(void) {
  st_policy_t *p = shape("drain");
  sg_act_form_t f = {.shape = p, .role = SG_ACT_DRAIN, .raw = 7};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .close_before_join = true};
  const char *s = "coproc C { drain; }; wait -f -- \"$C_PID\"";
  CHECK(drain_proof(s, &rule).finding == SG_ACT_RETAINED_WRITER);
  s = "coproc C { drain; }; f=${C[1]}; exec {f}>&-; wait \"$C_PID\"";
  CHECK(drain_proof(s, &rule).status == SG_EFFECT_UNKNOWN);
  s = "coproc C { drain; }; p=$C_PID; f=${C[1]}; exec {f}>&-; wait -f -- "
      "\"$p\"";
  sg_act_result_t r = drain_proof(s, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.report.status == 7);
  CHECK(drain_proof("coproc C { drain; }; wait -n", &rule).status ==
        SG_EFFECT_UNKNOWN);
  CHECK(drain_proof("coproc C { drain; }; wait -- -f", &rule).status ==
        SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void unjoined_is_distinct_from_blocked(void) {
  st_policy_t *p = shape("drain");
  sg_act_form_t f = {.shape = p, .role = SG_ACT_DRAIN};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .join_drains = true};
  const char *s = "coproc C { drain; }; fd=${C[1]}; exec {fd}>&-";
  sg_act_result_t r = drain_proof(s, &rule);
  CHECK(r.finding == SG_ACT_UNJOINED_DRAIN && !r.report.writers &&
        r.report.pending == 1 && !r.report.blocked && r.site.start == 0);
  CHECK(drain_proof(blocked_source, &rule).finding == SG_ACT_RETAINED_WRITER);
  CHECK(drain_proof(released_source, &rule).status == SG_EFFECT_NO_MATCH);
  rule.join_drains = false;
  rule.close_before_join = true;
  CHECK(drain_proof(s, &rule).status == SG_EFFECT_NO_MATCH);
  st_policy_free(p);
}

static void actual_write_slots_must_exist_and_agree(void) {
  st_policy_t *p = shape("compile * *");
  sg_act_form_t forms[] = {
      {.shape = p, .writes_known = true, .write_fields = 2},
      {.shape = p, .writes_known = true, .write_fields = 2}};
  shell_source_span_t fields[] = {FIELD(8, 1), FIELD(10, 1)};
  shell_act_request_t r = {
      .source = "compile a b", .command = FIELD(0, 7), .args = {fields, 2}};
  sg_act_selection_t selection;
  CHECK(sg_act_select(&r, forms, 2, &selection) == SHELL_DEP_OK &&
        selection.writes_known && selection.write_fields == 2);
  forms[1].write_fields = 1;
  CHECK(sg_act_select(&r, forms, 2, &selection) == SHELL_DEP_EUNMODELED);
  forms[0].write_fields = 4;
  CHECK(sg_act_select(&r, forms, 1, &selection) == SHELL_DEP_EUNMODELED);
  forms[0].write_fields = 0;
  CHECK(sg_act_select(&r, forms, 1, &selection) == SHELL_DEP_OK &&
        selection.writes_known);
  st_policy_free(p);
}

static void only_canonical_file_spelling_supplies_identity(void) {
  const char *cases[] = {"/out/a",  "/out/b", "/",      "/out/../a",
                         "/out//a", "./a",    "/out/.", "/out/"};
  for (unsigned i = 0; i < sizeof cases / sizeof *cases; ++i) {
    shell_source_span_t arg = FIELD(0, strlen(cases[i])), out;
    shell_act_request_t r = {.source = cases[i], .args = {&arg, 1}};
    CHECK(sg_act_output_path(&r, 0, &out) == (i < 2));
    CHECK(!sg_act_output_path(&r, 1, &out));
    if (i < 2)
      CHECK(out.length == arg.length);
  }
}

static void relative_and_absolute_write_keys_share_identity(void) {
  const char *s = "/out/a a out/a ../a /out/b";
  shell_source_span_t args[] = {FIELD(0, 6), FIELD(7, 1), FIELD(9, 5),
                                FIELD(15, 4), FIELD(20, 6)};
  shell_act_request_t r = {.source = s, .args = {args, 5}};
  sg_act_path_t a, b;
  sg_effect_operand_bytes_t cwd = {"/out", 4};
  CHECK(sg_act_path_resolve(&r, 0, cwd, &a) &&
        sg_act_path_resolve(&r, 1, cwd, &b) && !sg_act_path_compare(&a, &b));
  CHECK(sg_act_path_resolve(&r, 2, (sg_effect_operand_bytes_t){"/", 1}, &b) &&
        !sg_act_path_compare(&a, &b));
  CHECK(!sg_act_path_resolve(&r, 3, cwd, &b) &&
        !sg_act_path_resolve(&r, 1, (sg_effect_operand_bytes_t){0}, &b));
  CHECK(sg_act_path_resolve(&r, 4, cwd, &b) &&
        sg_act_path_compare(&a, &b) < 0 && sg_act_path_compare(&b, &a) > 0);
}

static void write_index_reuses_joined_keys_not_live_ones(void) {
  sg_act_writes_t set = {0};
  sg_act_path_t path = {.field = {"/x", 2}, .length = 2};
  shell_act_request_t r = {.worker = 1, .live = 1, .ordinal = 3};
  bool conflict;
  unsigned prior;
  CHECK(sg_act_write(&set, &path, &r, &conflict, &prior) == SHELL_DEP_OK &&
        !conflict);
  r.ordinal = 4;
  CHECK(sg_act_write(&set, &path, &r, &conflict, &prior) == SHELL_DEP_OK &&
        !conflict && set.count == 1);
  r.worker = 2;
  r.live = 3;
  r.ordinal = 6;
  CHECK(sg_act_write(&set, &path, &r, &conflict, &prior) == SHELL_DEP_OK &&
        conflict && prior == 3);
  r.worker = 3;
  r.live = 4;
  r.ordinal = 9;
  CHECK(sg_act_write(&set, &path, &r, &conflict, &prior) == SHELL_DEP_OK &&
        !conflict && set.count == 1);
  r.worker = 4;
  r.live = 12;
  CHECK(sg_act_write(&set, &path, &r, &conflict, &prior) == SHELL_DEP_OK &&
        conflict && prior == 9);
}

static void overlapping_workers_need_disjoint_complete_writes(void) {
  st_policy_t *build = shape("compile * *");
  sg_act_form_t f = {.shape = build,
                     .role = SG_ACT_JOB,
                     .writes_known = true,
                     .write_fields = 3};
  sg_act_rule_t rule = {.forms = &f,
                        .count = 1,
                        .id = 19,
                        .disjoint_outputs = true,
                        .cwd = {"/out", 4}};
  const char *good = "compile a b & compile c d & wait";
  const char *bad = "compile a b & compile c /out/b & wait";
  sg_act_result_t r = job_proof(good, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.output_count == 4);
  r = job_proof(bad, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.finding == SG_ACT_OUTPUT_CONFLICT &&
        r.ordinal == 1 && r.other_ordinal == 0 && r.output_field == 2);
  const char *joined =
      "compile a b & p=$!; compile c d & wait \"$p\"; compile /out/b a & wait";
  f.raw = 11;
  r = job_proof(joined, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.report.peak_pending == 2);
  CHECK(job_proof("compile a a & compile b b & wait", &rule).status ==
        SG_EFFECT_NO_MATCH);
  CHECK(job_proof("compile a ../b & wait", &rule).status == SG_EFFECT_UNKNOWN);
  f.writes_known = false;
  f.write_fields = 0;
  CHECK(job_proof(good, &rule).status == SG_EFFECT_UNKNOWN);
  st_policy_free(build);
}

static void workspace_belongs_to_the_launch_not_the_callee(void) {
  st_policy_t *p = shape("compile *");
  sg_act_form_t f = {.shape = p, .writes_known = true, .write_fields = 1};
  const char *s = "inner(){ compile \"$1\"; }; outer(){ inner \"$1\"; }; outer "
                  "/aa/a & outer /bb/b & wait";
  const char *a = strstr(s, "outer /aa/a"), *b = strstr(s, "outer /bb/b");
  CHECK(a && b);
  sg_act_workspace_t grants[] = {
      {.launch = FIELD(a - s, 11), .root = {"/aa", 3}},
      {.launch = FIELD(b - s, 11), .root = {"/bb", 3}}};
  sg_act_rule_t rule = {.id = 34,
                        .forms = &f,
                        .count = 1,
                        .workspace_outputs = true,
                        .workspaces = grants,
                        .workspace_count = 2};
  sg_act_result_t r = job_proof(s, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.report.requests == 2);
  grants[1].root.data = "/aa";
  r = job_proof(s, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.finding == SG_ACT_WORKSPACE_ESCAPE &&
        r.ordinal == 1);
  grants[1].root = (sg_effect_operand_bytes_t){"/b", 2};
  CHECK(job_proof(s, &rule).finding == SG_ACT_WORKSPACE_ESCAPE);
  rule.workspace_count = 1;
  CHECK(job_proof(s, &rule).status == SG_EFFECT_UNKNOWN);
  grants[1] = grants[0];
  rule.workspace_count = 2;
  CHECK(job_proof(s, &rule).status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void read_binding_needs_exact_evidence(void) {
  const char *s = "/a/b /a /a/b";
  shell_act_file_t files[] = {{.path = FIELD(0, 4), .object = 9, .version = 7},
                              {.path = FIELD(5, 2), .object = 4, .version = 2}};
  unsigned index = 99;
  CHECK(act_read_index(s, FIELD(8, 4), files, 2, &index) == SHELL_DEP_OK &&
        index == 0);
  files[1].path = FIELD(8, 4);
  CHECK(act_read_index(s, FIELD(0, 4), files, 2, &index) ==
        SHELL_DEP_EUNMODELED);
  files[0].version = 0;
  CHECK(act_read_index(s, FIELD(0, 4), files, 1, &index) ==
        SHELL_DEP_EUNMODELED);
  CHECK(act_read_index(s, FIELD(1, 3), files, 1, &index) ==
        SHELL_DEP_EUNMODELED);
}

static void bank_bounds_and_version_consistency(void) {
  const char *s = "/a/A/a/B";
  shell_act_file_t f[] = {{FIELD(0, 2), FIELD(3, 1), 2, 3},
                          {FIELD(4, 2), FIELD(7, 1), 2, 3}};
  CHECK(act_bank_check(s, 8, f, 2) == SHELL_DEP_EUNMODELED);
  f[1].body = f[0].body;
  CHECK(act_bank_check(s, 8, f, 2) == SHELL_DEP_OK);
  f[1].path.start = UINT32_MAX;
  CHECK(act_bank_check(s, 8, f, 2) == SHELL_DEP_EUNMODELED);
  f[1].path = FIELD(0, 2);
  f[1].body.length = 6;
  CHECK(act_bank_check(s, 8, f, 2) == SHELL_DEP_EUNMODELED);
}

static void bank_bodies_do_not_fall_through(void) {
  const char *s = "f(){ true; }; false"
                  "/i"
                  "v=A; f; return 3";
  act_program_t p;
  unsigned n = (unsigned)(strstr(s, "/i") - s);
  CHECK(act_compile(s, n, &p) == SHELL_DEP_OK);
  unsigned end = p.count;
  shell_act_file_t f = {FIELD(n, 2), FIELD(n + 2, (unsigned)strlen(s) - n - 2),
                        3, 4};
  CHECK(act_bank_compile(&p, &f, 1) == SHELL_DEP_OK && p.root_end == end &&
        p.count == end + 3 && p.ops[end + 1].kind == ACT_CALL);
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        report.status == 1 && !seen.count);
}

static void included_assignment_persists(void) {
  const char *s = "v=A; load /i; show \"$v\""
                  "/i"
                  "v=B; log \"$v\"";
  unsigned n = 23;
  shell_act_file_t file = {FIELD(n, 2), FIELD(n + 2, 13), 23, 42};
  act_program_t p;
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(act_compile(s, n, &p) == SHELL_DEP_OK &&
        act_bank_compile(&p, &file, 1) == SHELL_DEP_OK);
  p.ops[1].kind = ACT_INCLUDE;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 2 && seen.arg[0] == n + 4 && seen.arg[1] == n + 4 &&
        report.calls == 0 && report.reads == 1);
}

static void included_return_and_exit_are_different(void) {
  const char *s = "load /i || recover"
                  "/i"
                  "return 37; nope";
  unsigned n = 18;
  shell_act_file_t file = {FIELD(n, 2), FIELD(n + 2, 15), 23, 42};
  act_program_t p;
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(act_compile(s, n, &p) == SHELL_DEP_OK &&
        act_bank_compile(&p, &file, 1) == SHELL_DEP_OK);
  p.ops[0].kind = ACT_INCLUDE;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 1 && seen.head[0] == 11 && !report.status);
  p.ops[p.root_end].kind = ACT_TERMINATE_BYTE;
  seen = (seen_t){0};
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        !seen.count && report.status == 37 && report.explicit_exit);
}

static void include_arguments_do_not_rebind_caller(void) {
  const char *s =
      "g(){ sink \"$1\"; }; f(){ load /i inner; sink \"$1\"; }; f outer"
      "/i"
      "g nested; sink \"$1\"";
  unsigned n = 60;
  shell_act_file_t file = {FIELD(n, 2), FIELD(n + 2, 19), 23, 42};
  act_program_t p;
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(act_compile(s, n, &p) == SHELL_DEP_OK &&
        act_bank_compile(&p, &file, 1) == SHELL_DEP_OK);
  p.ops[p.defs[1].begin].kind = ACT_INCLUDE;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 3);
  CHECK(!memcmp(s + seen.arg[0], "nested", 6) &&
        !memcmp(s + seen.arg[1], "inner", 5) &&
        !memcmp(s + seen.arg[2], "outer", 5));
}

static void nested_includes_restore_source_positionals(void) {
  const char *s = "load /i A"
                  "/i/j"
                  "load /j B; op \"$1\""
                  "op \"$1\"";
  shell_act_file_t files[] = {{FIELD(9, 2), FIELD(13, 18), 1, 1},
                              {FIELD(11, 2), FIELD(31, 7), 2, 2}};
  act_program_t p;
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(act_compile(s, 9, &p) == SHELL_DEP_OK &&
        act_bank_compile(&p, files, 2) == SHELL_DEP_OK);
  p.ops[0].kind = p.ops[1].kind = ACT_INCLUDE;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 2 && s[seen.arg[0]] == 'B' && s[seen.arg[1]] == 'A');
  p.words[p.ops[1].words].bytes = FIELD(9, 2);
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_EUNMODELED);
}

static void only_reached_bindings_receive_sites(void) {
  const char *s = "false && load /i; load /i; load /i"
                  "/i"
                  "true";
  unsigned n = 34;
  shell_act_file_t file = {FIELD(n, 2), FIELD(n + 2, 4), 23, 42};
  act_program_t p;
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(act_compile(s, n, &p) == SHELL_DEP_OK &&
        act_bank_compile(&p, &file, 1) == SHELL_DEP_OK);
  for (unsigned j = 1; j <= 3; ++j)
    p.ops[j].kind = ACT_INCLUDE;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        report.reads == 2 && report.read_set == 1 &&
        report.first_read[0].start == 18);
  p.ops[0].value = 0;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        report.reads == 3 && report.first_read[0].start == 9);
}

static void version_grants_do_not_cross_pair(void) {
  const char *s = "load /i"
                  "/i"
                  "true";
  unsigned n = 7;
  shell_act_file_t file = {FIELD(n, 2), FIELD(n + 2, 4), 23, 42};
  act_program_t p;
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(act_compile(s, n, &p) == SHELL_DEP_OK &&
        act_bank_compile(&p, &file, 1) == SHELL_DEP_OK);
  p.ops[0].kind = ACT_INCLUDE;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK);
  sg_act_version_t grants[] = {{23, 1}, {5, 42}};
  sg_act_rule_t rule = {
      .check_sources = true, .versions = grants, .version_count = 2};
  shell_act_entry_t entry = clean;
  entry.files = &file;
  entry.file_count = 1;
  shell_source_span_t site;
  CHECK(!sg_act_sources(&entry, &rule, &report, &site) && site.length == 7);
  grants[1].object = 23;
  CHECK(sg_act_sources(&entry, &rule, &report, &site));
}

static void approved_source_bytes_drive_subsequent_policy(void) {
  const char *s = "v=old; source /i; op \"$v\""
                  "/i"
                  "v=new; return 6";
  unsigned n = 25;
  shell_act_file_t file = {FIELD(n, 2), FIELD(n + 2, 15), 23, 42};
  shell_act_entry_t entry = clean;
  entry.files = &file;
  entry.file_count = 1;
  entry.bank_size = strlen(s);
  st_policy_t *ok = shape("op new");
  sg_act_form_t f = {.shape = ok, .raw = 12};
  sg_act_version_t allow = {23, 42};
  sg_act_rule_t rule = {.forms = &f,
                        .count = 1,
                        .check_sources = true,
                        .versions = &allow,
                        .version_count = 1};
  sg_act_result_t r = sg_act_evaluate(s, n, &entry, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.report.status == 12 &&
        r.report.reads == 1);
  allow.version = 9;
  r = sg_act_evaluate(s, n, &entry, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.finding == SG_ACT_SOURCE_VERSION &&
        r.site.start == 7);
  CHECK(sg_act_evaluate(s, n, &clean, &rule).status == SG_EFFECT_UNKNOWN);
  CHECK(sg_act_evaluate(". /x", 4, &clean, &rule).status == SG_EFFECT_UNKNOWN);
  entry.bank_size = n;
  CHECK(sg_act_evaluate(s, n, &entry, &rule).status == SG_EFFECT_UNKNOWN);
  st_policy_free(ok);
}

static void source_branches_retain_correlated_status(void) {
  const char *s = ". /i; op \"$v\""
                  "/i"
                  "if probe; then v=A; else v=B; fi";
  unsigned n = 13;
  shell_act_file_t file = {FIELD(n, 2), FIELD(n + 2, 32), 23, 42};
  shell_act_entry_t entry = clean;
  entry.files = &file;
  entry.file_count = 1;
  entry.bank_size = strlen(s);
  st_policy_t *a = shape("probe"), *b = shape("op A"), *c = shape("op B");
  sg_act_form_t forms[] = {{.shape = a, .alternative = true, .other = 8},
                           {.shape = b, .raw = 3},
                           {.shape = c, .raw = 4}};
  sg_act_rule_t rule = {.forms = forms, .count = 3};
  sg_act_paths_t paths = sg_act_paths(s, n, &entry, &rule);
  CHECK(paths.complete && paths.routes == 2 && paths.normal[0] == 24);
  rule.count = 2;
  CHECK(!sg_act_paths(s, n, &entry, &rule).complete);
  st_policy_free(a);
  st_policy_free(b);
  st_policy_free(c);
}

static void source_for_uses_argument_frame(void) {
  const char *s = "f(){ . /i A B; op \"$1\"; }; f C"
                  "/i"
                  "for v; do op \"$v\"; done";
  unsigned n = 30;
  shell_act_file_t file = {FIELD(n, 2), FIELD(n + 2, 23), 23, 42};
  shell_act_entry_t entry = clean;
  entry.files = &file;
  entry.file_count = 1;
  entry.bank_size = strlen(s);
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, n, &entry, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 3);
  for (unsigned i = 0; i < 3; ++i)
    CHECK(s[seen.arg[i]] == (char)('A' + i));
}

static void shift_in_source_does_not_consume_function_args(void) {
  const char *s = "f(){ . /i A B; op \"$1\"; }; f C"
                  "/i"
                  "shift; op \"$1\"";
  unsigned n = 30;
  shell_act_file_t file = {FIELD(n, 2), FIELD(n + 2, 14), 23, 42};
  shell_act_entry_t entry = clean;
  entry.files = &file;
  entry.file_count = 1;
  entry.bank_size = strlen(s);
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, n, &entry, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 2 && s[seen.arg[0]] == 'B' && s[seen.arg[1]] == 'C');
  const char *other = "f(){ . /i; op \"$1\"; }; f C"
                      "/i"
                      "shift; op \"$1\"";
  unsigned len = (unsigned)(strstr(other, "/ishift") - other);
  file.path.start = len;
  file.body.start = len + 2;
  entry.bank_size = strlen(other);
  CHECK(shell_act_analyze(other, len, &entry, observe, &seen, &report) ==
        SHELL_DEP_EUNMODELED);
}

static void source_local_expires_at_function_exit(void) {
  const char *s = "f(){ . /i; op \"$v\"; }; v=root; f; op \"$v\""
                  "/i"
                  "local v=child";
  unsigned n = 41;
  shell_act_file_t file = {FIELD(n, 2), FIELD(n + 2, 13), 23, 42};
  shell_act_entry_t entry = clean;
  entry.files = &file;
  entry.file_count = 1;
  entry.bank_size = strlen(s);
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, n, &entry, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 2 && !memcmp(s + seen.arg[0], "child", 5) &&
        !memcmp(s + seen.arg[1], "root", 4));
}

static void source_without_arguments_shifts_function(void) {
  const char *s = "f(){ . /i; op \"$1\"; }; f A B"
                  "/i"
                  "shift; op \"$1\"";
  unsigned n = 28;
  shell_act_file_t file = {FIELD(n, 2), FIELD(n + 2, 14), 23, 42};
  shell_act_entry_t entry = clean;
  entry.files = &file;
  entry.file_count = 1;
  entry.bank_size = strlen(s);
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, n, &entry, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 2 && s[seen.arg[0]] == 'B' && seen.arg[0] == seen.arg[1]);
}

static void source_set_replaces_only_the_effective_frame(void) {
  const char *s = "f(){ . /i A; op \"$1\"; . /i; op \"$1\"; }; f C"
                  "/i"
                  "set -- D; op \"$1\"";
  unsigned n = 43;
  shell_act_file_t file = {FIELD(n, 2), FIELD(n + 2, 17), 23, 42};
  shell_act_entry_t entry = clean;
  entry.files = &file;
  entry.file_count = 1;
  entry.bank_size = strlen(s);
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, n, &entry, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 4);
  CHECK(s[seen.arg[0]] == 'D' && s[seen.arg[1]] == 'C' &&
        s[seen.arg[2]] == 'D' && s[seen.arg[3]] == 'D');
}

static void source_trap_keeps_early_payload(void) {
  const char *s = "v=first; . /i; v=last"
                  "/i"
                  "trap \"receipt $v\" EXIT; return 3";
  unsigned n = 21;
  shell_act_file_t file = {FIELD(n, 2), FIELD(n + 2, 32), 23, 42};
  shell_act_entry_t entry = clean;
  entry.files = &file;
  entry.file_count = 1;
  entry.bank_size = strlen(s);
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, n, &entry, observe, &seen, &report) ==
        SHELL_DEP_EUNMODELED);
  entry.exit_actions = true;
  CHECK(shell_act_analyze(s, n, &entry, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 1 && seen.arg[0] == 2 && report.action_ran &&
        !report.status);
}

static void executable_miss_is_not_an_unknown_slot(void) {
  shell_act_candidate_t keys[] = {
      {"/a/op", 5, 0}, {"/a/opt", 6, 4}, {"/b/op", 5, 7}};
  shell_act_search_t search = {keys, 3, "/a", 2, NULL, 0};
  const shell_act_candidate_t *hit = act_candidate(&search, "/a/op", 5);
  CHECK(hit && !hit->identity &&
        act_candidate(&search, "/a/opt", 6)->identity == 4);
  CHECK(!act_candidate(&search, "/a/o", 4) &&
        !act_candidate(&search, "/b/opp", 6));
}

static void path_lookup_requires_the_entire_prefix(void) {
  shell_act_candidate_t t[] = {{"/a/op", 5, 0}, {"/b/op", 5, 22}};
  shell_act_search_t search = {t, 2, "/a:/b", 5, NULL, 0};
  uint64_t id = 0;
  CHECK(act_resolve(&search, "op", 2, &id) == SHELL_DEP_OK && id == 22);
  t[0].identity = 11;
  CHECK(act_resolve(&search, "op", 2, &id) == SHELL_DEP_OK && id == 11);
  search.candidates = t + 1;
  search.count = 1;
  CHECK(act_resolve(&search, "op", 2, &id) == SHELL_DEP_EUNMODELED);
  CHECK(act_resolve(&search, "/b/op", 5, &id) == SHELL_DEP_OK && id == 22);
  CHECK(act_resolve(&search, "./op", 4, &id) == SHELL_DEP_EUNMODELED);
}

static void unproved_search_never_reaches_a_model(void) {
  st_policy_t *shape_op = shape("op");
  shell_act_candidate_t table[] = {{"/a/op", 5, 11}, {"/b/op", 5, 22}};
  shell_act_search_t search = {
      .candidates = table, .count = 2, .path = "/a:/b", .length = 5};
  shell_act_entry_t e = clean;
  e.search = &search;
  sg_act_form_t f = {.shape = shape_op, .raw = 7};
  sg_act_rule_t rule = {.forms = &f, .count = 1};
  CHECK(sg_act_evaluate("op", 2, &e, &rule).report.status == 7);
  search.count = 0;
  CHECK(sg_act_evaluate("op", 2, &e, &rule).status == SG_EFFECT_UNKNOWN);
  CHECK(sg_act_evaluate("true", 4, &e, &rule).status == SG_EFFECT_NO_MATCH);
  e.exit_actions = true;
  const char *s = "v=A; trap 'op \"$v\"' EXIT";
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_EUNMODELED &&
        !seen.count);
  st_policy_free(shape_op);
}

static void same_argv_can_have_distinct_executable_contracts(void) {
  st_policy_t *shape_op = shape("op");
  shell_act_candidate_t table[] = {{"/a/op", 5, 11}, {"/b/op", 5, 22}};
  shell_act_search_t search = {
      .candidates = table, .count = 2, .path = "/a:/b", .length = 5};
  shell_act_entry_t e = clean;
  e.search = &search;
  sg_act_form_t f = {.shape = shape_op, .raw = 7};
  sg_act_rule_t rule = {.forms = &f, .count = 1};
  f.executable = 11;
  sg_act_form_t forms[] = {f, {.shape = shape_op, .executable = 22, .raw = 18}};
  rule.forms = forms;
  rule.count = 2;
  CHECK(sg_act_evaluate("op", 2, &e, &rule).report.status == 7);
  table[0].identity = 0;
  CHECK(sg_act_evaluate("op", 2, &e, &rule).report.status == 18);
  CHECK(sg_act_evaluate("op", 2, &clean, &rule).status == SG_EFFECT_UNKNOWN);
  st_policy_free(shape_op);
}

static void approved_tools_need_the_resolved_identity(void) {
  st_policy_t *shape_op = shape("op");
  shell_act_candidate_t table[] = {{"/a/op", 5, 11}, {"/b/op", 5, 22}};
  shell_act_search_t search = {
      .candidates = table, .count = 2, .path = "/a:/b", .length = 5};
  shell_act_entry_t e = clean;
  e.search = &search;
  sg_act_form_t f = {.shape = shape_op, .raw = 7};
  sg_act_rule_t rule = {.forms = &f, .count = 1};
  uint64_t ids[] = {11};
  rule.check_tools = true;
  rule.tools = ids;
  rule.tool_count = 1;
  CHECK(sg_act_evaluate("op", 2, &e, &rule).status == SG_EFFECT_NO_MATCH);
  table[0].identity = 0;
  sg_act_result_t r = sg_act_evaluate("op", 2, &e, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.finding == SG_ACT_TOOL &&
        r.executable == 22 && r.report.status == 7);
  CHECK(sg_act_evaluate("op", 2, &clean, &rule).status == SG_EFFECT_UNKNOWN);
  st_policy_free(shape_op);
}

static void typed_path_changes_do_not_escape_workers(void) {
  st_policy_t *shape_op = shape("op");
  shell_act_candidate_t table[] = {{"/a/op", 5, 11}, {"/b/op", 5, 22}};
  shell_act_search_t search = {
      .candidates = table, .count = 2, .path = "/a:/b", .length = 5};
  shell_act_entry_t e = clean;
  e.search = &search;
  sg_act_form_t f = {.shape = shape_op, .raw = 7};
  sg_act_rule_t rule = {.forms = &f, .count = 1};
  uint64_t ids[] = {11};
  rule.check_tools = true;
  rule.tools = ids;
  rule.tool_count = 1;
  const char *s = "f(){ v=/b; op; }; f & wait; op";
  act_program_t p;
  CHECK(act_compile(s, strlen(s), &p) == SHELL_DEP_OK);
  p.search = &search;
  p.ops[0].kind = ACT_PATH;
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 2 && seen.executables[0] == 22 &&
        seen.executables[1] == 11);
  CHECK(rule.check_tools && e.search == &search);
  st_policy_free(shape_op);
}

static void path_writes_follow_branches_and_sources(void) {
  const char *s = "false && PATH=/b; op; . /i; op"
                  "/i"
                  "dir=/b; PATH=\"$dir\"";
  unsigned n = 30;
  shell_act_file_t file = {FIELD(n, 2), FIELD(n + 2, 19), 23, 42};
  shell_act_entry_t entry = clean;
  entry.files = &file;
  entry.file_count = 1;
  entry.bank_size = strlen(s);
  st_policy_t *shape_op = shape("op");
  shell_act_candidate_t table[] = {{"/a/op", 5, 11}, {"/b/op", 5, 22}};
  shell_act_search_t search = {
      .candidates = table, .count = 2, .path = "/a:/b", .length = 5};
  shell_act_entry_t e = clean;
  e.search = &search;
  sg_act_form_t f = {.shape = shape_op, .raw = 7};
  sg_act_rule_t rule = {.forms = &f, .count = 1};
  uint64_t ids[] = {11};
  rule.check_tools = true;
  rule.tools = ids;
  rule.tool_count = 1;
  entry.search = e.search;
  sg_act_result_t r = sg_act_evaluate(s, n, &entry, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.ordinal == 1 && r.executable == 22);
  CHECK(sg_act_evaluate("PATH=/b; op", 11, &clean, &rule).status ==
        SG_EFFECT_UNKNOWN);
  st_policy_free(shape_op);
}

static void typed_override_is_not_an_operand(void) {
  const char *s = "op; op";
  act_program_t p;
  CHECK(act_compile(s, strlen(s), &p) == SHELL_DEP_OK);
  shell_act_candidate_t table[] = {{"/a/op", 5, 11}, {"/op", 3, 22}};
  shell_act_search_t search = {table, 2, "/a", 2, NULL, 0};
  p.search = &search;
  p.source = "op; op/";
  p.ops[0].override_path = true;
  p.ops[0].prefix.bytes = FIELD(6, 1);
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 2 && seen.executables[0] == 22 &&
        seen.executables[1] == 11 && seen.arg[0] == UINT32_MAX);
}

static void temporary_path_wins_for_one_external(void) {
  st_policy_t *shape_op = shape("op");
  shell_act_candidate_t table[] = {{"/a/op", 5, 11}, {"/b/op", 5, 22}};
  shell_act_search_t search = {
      .candidates = table, .count = 2, .path = "/a:/b", .length = 5};
  shell_act_entry_t e = clean;
  e.search = &search;
  sg_act_form_t f = {.shape = shape_op, .raw = 7};
  sg_act_rule_t rule = {.forms = &f, .count = 1};
  uint64_t ids[] = {11};
  rule.check_tools = true;
  rule.tools = ids;
  rule.tool_count = 1;
  const char *s = "f(){ PATH=\"$1\" op; op; }; f /b";
  sg_act_result_t r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.executable == 22 && r.ordinal == 0 &&
        r.report.requests == 2);
  ids[0] = 22;
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.executable == 11 && r.ordinal == 1);
  const char *bad = "f(){ op; }; PATH=/b f";
  CHECK(sg_act_evaluate(bad, strlen(bad), &e, &rule).status ==
        SG_EFFECT_UNKNOWN);
  st_policy_free(shape_op);
}

static void local_path_scopes_nested_calls(void) {
  st_policy_t *shape_op = shape("op");
  shell_act_candidate_t table[] = {{"/a/op", 5, 11}, {"/b/op", 5, 22}};
  shell_act_search_t search = {
      .candidates = table, .count = 2, .path = "/a:/b", .length = 5};
  shell_act_entry_t e = clean;
  e.search = &search;
  sg_act_form_t f = {.shape = shape_op, .raw = 7};
  sg_act_rule_t rule = {.forms = &f, .count = 1};
  uint64_t ids[] = {11};
  rule.check_tools = true;
  rule.tools = ids;
  rule.tool_count = 1;
  const char *s = "g(){ op; }; f(){ local PATH=/b; g; }; f; g";
  sg_act_result_t r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.ordinal == 0 && r.executable == 22);
  ids[0] = 22;
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.ordinal == 1 && r.executable == 11);
  st_policy_free(shape_op);
}

static void command_bypass_resolves_a_shadowed_tool(void) {
  st_policy_t *shape_op = shape("op");
  shell_act_candidate_t table[] = {{"/a/op", 5, 11}, {"/b/op", 5, 22}};
  shell_act_search_t search = {
      .candidates = table, .count = 2, .path = "/a:/b", .length = 5};
  shell_act_entry_t e = clean;
  e.search = &search;
  sg_act_form_t f = {.shape = shape_op, .raw = 7};
  sg_act_rule_t rule = {.forms = &f, .count = 1};
  uint64_t ids[] = {11};
  rule.check_tools = true;
  rule.tools = ids;
  rule.tool_count = 1;
  const char *s = "op(){ true; }; op; command -- op";
  sg_act_result_t r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.report.calls == 1 &&
        r.report.requests == 1 && r.report.status == 7);
  CHECK(sg_act_evaluate("command -p op", 13, &e, &rule).status ==
        SG_EFFECT_UNKNOWN);
  CHECK(sg_act_evaluate("command true", 12, &e, &rule).status ==
        SG_EFFECT_UNKNOWN);
  st_policy_free(shape_op);
}

static void function_grants_bind_definitions_not_launch_names(void) {
  st_policy_t *shape_op = shape("op");
  shell_act_candidate_t table[] = {{"/a/op", 5, 11}, {"/b/op", 5, 22}};
  shell_act_search_t search = {
      .candidates = table, .count = 2, .path = "/a:/b", .length = 5};
  shell_act_entry_t e = clean;
  e.search = &search;
  sg_act_form_t f = {.shape = shape_op, .raw = 7};
  sg_act_rule_t rule = {.forms = &f, .count = 1};
  uint64_t ids[] = {11};
  rule.check_tools = true;
  rule.tools = ids;
  rule.tool_count = 1;
  const char *s = "op(){ true; }; op; command op";
  rule.check_functions = true;
  sg_act_result_t r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.finding == SG_ACT_FUNCTION &&
        r.site.start == 15);
  shell_source_span_t grant = FIELD(0, 2);
  rule.functions = &grant;
  rule.function_count = 1;
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).complete);
  grant.start = 15;
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).status == SG_EFFECT_MATCH);
  st_policy_free(shape_op);
}

static void fixed_builtin_is_not_an_executable(void) {
  st_policy_t *shape_op = shape("op");
  shell_act_candidate_t table[] = {{"/a/op", 5, 11}, {"/b/op", 5, 22}};
  shell_act_search_t search = {
      .candidates = table, .count = 2, .path = "/a:/b", .length = 5};
  shell_act_entry_t e = clean;
  e.search = &search;
  sg_act_form_t f = {.shape = shape_op, .raw = 7};
  sg_act_rule_t rule = {.forms = &f, .count = 1};
  uint64_t ids[] = {11};
  rule.check_tools = true;
  rule.tools = ids;
  rule.tool_count = 1;
  rule.check_fixed = true;
  rule.fixed_allowed = SHELL_ACT_FIXED_TRUE;
  const char *s = "true || false; op";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "true && false; op";
  sg_act_result_t r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.finding == SG_ACT_FIXED_BUILTIN &&
        r.site.start == 8);
  s = ":; op";
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).status == SG_EFFECT_MATCH);
  st_policy_free(shape_op);
}

static void relative_command_never_searches_path(void) {
  shell_act_candidate_t table[] = {{"/a/op", 5, 11}, {"/b/x/op", 7, 22}};
  shell_act_search_t search = {.candidates = table,
                               .count = 2,
                               .path = "/a",
                               .length = 2,
                               .directory = "/b",
                               .directory_length = 2};
  shell_act_entry_t e = clean;
  e.search = &search;
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(shell_act_analyze("x/op", 4, &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.executables[0] == 22);
  CHECK(shell_act_analyze("../op", 5, &e, observe, &seen, &report) ==
        SHELL_DEP_EUNMODELED);
  search.directory = NULL;
  search.directory_length = 0;
  CHECK(shell_act_analyze("x/op", 4, &e, observe, &seen, &report) ==
        SHELL_DEP_EUNMODELED);
}

static void access_roles_require_complete_consistent_forms(void) {
  st_policy_t *p = shape("plan * *");
  sg_act_access_t access = {.reads = 1};
  sg_act_form_t f = {
      .shape = p, .writes_known = true, .write_fields = 2, .access = &access};
  sg_act_rule_t rule = {.forms = &f, .count = 1};
  shell_source_span_t fields[] = {FIELD(5, 1), FIELD(7, 1)};
  shell_act_request_t r = {
      .source = "plan a b", .command = FIELD(0, 4), .args = {fields, 2}};
  sg_act_selection_t selection;
  CHECK(sg_act_select(&r, rule.forms, 1, &selection) == SHELL_DEP_OK &&
        selection.access == &access);
  access.metadata = 4;
  CHECK(sg_act_select(&r, &f, 1, &selection) == SHELL_DEP_EUNMODELED);
  access.metadata = 0;
  sg_act_form_t forms[] = {f, f};
  forms[1].access = NULL;
  CHECK(sg_act_select(&r, forms, 2, &selection) == SHELL_DEP_EUNMODELED);
  f.writes_known = false;
  f.write_fields = 0;
  CHECK(sg_act_select(&r, &f, 1, &selection) == SHELL_DEP_EUNMODELED);
  st_policy_free(p);
}

static void workspace_covers_read_and_mutation_roles(void) {
  st_policy_t *p = shape("plan * *");
  sg_act_access_t access = {.reads = 1};
  sg_act_form_t f = {
      .shape = p, .writes_known = true, .write_fields = 2, .access = &access};
  sg_act_rule_t rule = {.forms = &f, .count = 1};
  const char *s = "f(){ plan \"$@\"; }; f /a/x /a/y & f /b/y /b/z & wait";
  sg_act_workspace_t grants[] = {{FIELD(strstr(s, "f /a") - s, 11), {"/a", 2}},
                                 {FIELD(strstr(s, "f /b") - s, 11), {"/b", 2}}};
  rule.workspace_access = true;
  rule.workspaces = grants;
  rule.workspace_count = 2;
  CHECK(job_proof(s, &rule).status == SG_EFFECT_NO_MATCH);
  const char *bad = "f(){ plan \"$@\"; }; f /b/x /a/y & f /b/y /b/z & wait";
  sg_act_result_t r = job_proof(bad, &rule);
  CHECK(r.finding == SG_ACT_WORKSPACE_ESCAPE && r.output_field == 1);
  access.reads = 0;
  access.removals = 1;
  CHECK(job_proof(bad, &rule).status == SG_EFFECT_MATCH);
  f.access = NULL;
  CHECK(job_proof(s, &rule).status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void grants_must_cover_all_operations_on_a_field(void) {
  st_policy_t *p = shape("plan * *");
  sg_act_access_t access = {.reads = 1};
  sg_act_form_t f = {
      .shape = p, .writes_known = true, .write_fields = 2, .access = &access};
  sg_act_rule_t rule = {.forms = &f, .count = 1};
  sg_act_grant_t grants[] = {{{"/in", 3}, SG_ACT_READ, false},
                             {{"/out", 4}, SG_ACT_WRITE, false}};
  rule.check_access = true;
  rule.grants = grants;
  rule.grant_count = 2;
  const char *s = "plan /in/a /out/b";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_NO_MATCH);
  access.metadata = 2;
  sg_act_result_t r = sg_act_evaluate(s, strlen(s), &clean, &rule);
  CHECK(r.finding == SG_ACT_ACCESS && r.output_field == 2 &&
        r.denied == SG_ACT_METADATA);
  grants[1].operations |= SG_ACT_METADATA;
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_NO_MATCH);
  s = "plan /inbox/a /out/b";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status == SG_EFFECT_MATCH);
  st_policy_free(p);
}

static void single_file_grant_does_not_authorize_descendants(void) {
  st_policy_t *p = shape("plan * *");
  sg_act_access_t access = {.reads = 1};
  sg_act_form_t f = {
      .shape = p, .writes_known = true, .write_fields = 2, .access = &access};
  sg_act_rule_t rule = {.forms = &f, .count = 1};
  sg_act_grant_t grants[] = {{{"/in", 3}, SG_ACT_READ, false},
                             {{"/out/b", 6}, SG_ACT_WRITE, true}};
  rule.check_access = true;
  rule.grants = grants;
  rule.grant_count = 2;
  rule.cwd = (sg_effect_operand_bytes_t){"/out", 4};
  const char *s = "plan /in/a b";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_NO_MATCH);
  s = "plan /in/a b/c";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status == SG_EFFECT_MATCH);
  grants[1].exact = false;
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_NO_MATCH);
  st_policy_free(p);
}

static void traversal_cannot_borrow_a_nearby_closure(void) {
  st_policy_t *p = shape("walk *");
  sg_effect_operand_bytes_t targets[] = {{"/a/y", 4}, {"/a/z", 4}};
  sg_act_tree_t tree = {
      .start = {"/a/x", 4}, .complete = true, .targets = targets, .count = 2};
  sg_act_walk_t walk = {
      .field = 1, .operations = SG_ACT_REMOVE, .trees = &tree, .count = 1};
  sg_act_access_t access = {.walk = &walk};
  sg_act_form_t f = {.shape = p, .writes_known = true, .access = &access};
  sg_act_grant_t grant = {.root = {"/a", 2}, .operations = SG_ACT_REMOVE};
  sg_act_rule_t rule = {.forms = &f,
                        .count = 1,
                        .check_access = true,
                        .grants = &grant,
                        .grant_count = 1};
  shell_source_span_t field = FIELD(5, 1);
  shell_act_request_t r = {
      .source = "walk x", .command = FIELD(0, 4), .args = {&field, 1}};
  const sg_act_tree_t *found;
  rule.cwd = (sg_effect_operand_bytes_t){"/a", 2};
  CHECK(sg_act_tree_select(&r, &walk, rule.cwd, &found) == SHELL_DEP_OK &&
        found == &tree);
  tree.complete = false;
  CHECK(sg_act_tree_select(&r, &walk, rule.cwd, &found) ==
        SHELL_DEP_EUNMODELED);
  tree.complete = true;
  tree.start.data = "/b/x";
  CHECK(sg_act_tree_select(&r, &walk, rule.cwd, &found) ==
        SHELL_DEP_EUNMODELED);
  sg_act_tree_t duplicate[] = {tree, tree};
  walk.trees = duplicate;
  walk.count = 2;
  rule.cwd.data = "/b";
  CHECK(sg_act_tree_select(&r, &walk, rule.cwd, &found) ==
        SHELL_DEP_EUNMODELED);
  CHECK(sg_act_evaluate("walk x", 6, &clean, &rule).status ==
        SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void contained_start_does_not_prove_contained_walk(void) {
  st_policy_t *p = shape("walk *");
  sg_effect_operand_bytes_t targets[] = {{"/a/y", 4}, {"/a/z", 4}};
  sg_act_tree_t tree = {
      .start = {"/a/x", 4}, .complete = true, .targets = targets, .count = 2};
  sg_act_walk_t walk = {
      .field = 1, .operations = SG_ACT_REMOVE, .trees = &tree, .count = 1};
  sg_act_access_t access = {.walk = &walk};
  sg_act_form_t f = {.shape = p, .writes_known = true, .access = &access};
  sg_act_grant_t grant = {.root = {"/a", 2}, .operations = SG_ACT_REMOVE};
  sg_act_rule_t rule = {.forms = &f,
                        .count = 1,
                        .check_access = true,
                        .grants = &grant,
                        .grant_count = 1};
  f.raw = 17;
  const char *s = "walk /a/x";
  sg_act_result_t r = sg_act_evaluate(s, strlen(s), &clean, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.report.status == 17);
  targets[1].data = "/b/z";
  r = sg_act_evaluate(s, strlen(s), &clean, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.finding == SG_ACT_ACCESS &&
        r.target == 2 && r.denied == SG_ACT_REMOVE);
  tree.complete = false;
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_UNKNOWN);
  tree.complete = true;
  tree.count = 0;
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_NO_MATCH);
  st_policy_free(p);
}

static void traversal_cannot_cross_the_owner_boundary(void) {
  st_policy_t *p = shape("walk *");
  sg_effect_operand_bytes_t targets[] = {{"/a/y", 4}, {"/a/z", 4}};
  sg_act_tree_t tree = {
      .start = {"/a/x", 4}, .complete = true, .targets = targets, .count = 2};
  sg_act_walk_t walk = {
      .field = 1, .operations = SG_ACT_REMOVE, .trees = &tree, .count = 1};
  sg_act_access_t access = {.walk = &walk};
  sg_act_form_t f = {.shape = p, .writes_known = true, .access = &access};
  sg_act_grant_t grant = {.root = {"/a", 2}, .operations = SG_ACT_REMOVE};
  sg_act_rule_t rule = {.forms = &f,
                        .count = 1,
                        .check_access = true,
                        .grants = &grant,
                        .grant_count = 1};
  const char *s = "walk /a/x & wait";
  sg_act_workspace_t owner = {FIELD(0, 9), {"/a", 2}};
  rule.workspace_access = true;
  rule.workspaces = &owner;
  rule.workspace_count = 1;
  rule.check_access = false;
  CHECK(job_proof(s, &rule).status == SG_EFFECT_NO_MATCH);
  targets[0].data = "/b/y";
  sg_act_result_t r = job_proof(s, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.finding == SG_ACT_WORKSPACE_ESCAPE &&
        r.target == 1);
  rule.workspace_count = 0;
  CHECK(job_proof(s, &rule).status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void walk_writes_conflict_only_until_join(void) {
  st_policy_t *p = shape("walk *");
  sg_effect_operand_bytes_t targets[] = {{"/a/y", 4}, {"/a/z", 4}};
  sg_act_tree_t tree = {
      .start = {"/a/x", 4}, .complete = true, .targets = targets, .count = 2};
  sg_act_walk_t walk = {
      .field = 1, .operations = SG_ACT_REMOVE, .trees = &tree, .count = 1};
  sg_act_access_t access = {.walk = &walk};
  sg_act_form_t f = {.shape = p, .writes_known = true, .access = &access};
  sg_act_grant_t grant = {.root = {"/a", 2}, .operations = SG_ACT_REMOVE};
  sg_act_rule_t rule = {.forms = &f,
                        .count = 1,
                        .check_access = true,
                        .grants = &grant,
                        .grant_count = 1};
  st_policy_t *other = shape("emit *");
  sg_act_form_t forms[] = {
      f, {.shape = other, .writes_known = true, .write_fields = 1}};
  walk.operations = SG_ACT_WRITE;
  rule.forms = forms;
  rule.count = 2;
  rule.check_access = false;
  rule.disjoint_outputs = true;
  sg_act_result_t r = job_proof("emit /a/z & walk /a/x & wait", &rule);
  CHECK(r.finding == SG_ACT_OUTPUT_CONFLICT && r.target == 2 &&
        r.other_ordinal == 0 && r.ordinal == 1);
  r = job_proof("walk /a/x & wait; emit /a/z & wait", &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.output_count == 2);
  walk.operations = SG_ACT_READ;
  CHECK(job_proof("emit /a/z & walk /a/x & wait", &rule).status ==
        SG_EFFECT_NO_MATCH);
  st_policy_free(other);
  st_policy_free(p);
}

static void helper_view_preserves_empty_and_spaced_fields(void) {
  const char *s = "wrap flag tool a b";
  shell_source_span_t fields[] = {FIELD(5, 4), FIELD(10, 4), FIELD(15, 3),
                                  FIELD(18, 0)};
  shell_act_request_t r = {.source = s,
                           .command = FIELD(0, 4),
                           .args = {fields, 4},
                           .worker = 7,
                           .ordinal = 12,
                           .executable = 99};
  shell_act_request_t child;
  CHECK(sg_act_child(&r, 2, &child) == SHELL_DEP_OK &&
        child.command.start == 10 && child.args.count == 2 &&
        child.args.fields[0].length == 3 && !child.args.fields[1].length &&
        child.worker == 7 && child.ordinal == 12 && !child.executable);
  CHECK(sg_act_child(&r, 4, &child) == SHELL_DEP_EUNMODELED &&
        sg_act_child(&r, 5, &child) == SHELL_DEP_EUNMODELED);
}

static void wrappers_cannot_supply_helper_identity(void) {
  st_policy_t *parent = shape("wrap * *"), *inner = shape("tool *");
  shell_act_candidate_t table[] = {{"/a/wrap", 7, 11}, {"/b/tool", 7, 22}};
  shell_act_search_t outer = {
      .candidates = table, .count = 2, .path = "/a", .length = 2};
  shell_act_search_t nested = outer;
  nested.path = "/b";
  shell_act_entry_t e = clean;
  e.search = &outer;
  sg_act_access_t empty = {0};
  sg_act_form_t child = {.shape = inner,
                         .executable = 22,
                         .access = &empty,
                         .writes_known = true,
                         .write_fields = 1};
  sg_act_helper_t spec = {
      .field = 1, .forms = &child, .count = 1, .search = &nested};
  sg_act_form_t f = {.shape = parent,
                     .helper = &spec,
                     .raw = 6,
                     .access = &empty,
                     .writes_known = true};
  sg_act_rule_t rule = {.forms = &f, .count = 1};
  const char *s = "wrap tool /a/x";
  shell_source_span_t fields[] = {FIELD(5, 4), FIELD(10, 4)};
  shell_act_request_t r = {
      .source = s, .command = FIELD(0, 4), .args = {fields, 2}};
  sg_act_selection_t selection, actual;
  shell_act_request_t view;
  CHECK(sg_act_select(&r, rule.forms, 1, &selection) == SHELL_DEP_OK &&
        selection.helper == &spec);
  CHECK(sg_act_helper_select(&r, &spec, &view, &actual) == SHELL_DEP_OK &&
        view.executable == 22 && view.args.count == 1 &&
        actual.write_fields == 1);
  spec.search = e.search;
  CHECK(sg_act_helper_select(&r, &spec, &view, &actual) ==
        SHELL_DEP_EUNMODELED);
  spec.search = &nested;
  child.helper = &spec;
  CHECK(sg_act_helper_select(&r, &spec, &view, &actual) ==
        SHELL_DEP_EUNMODELED);
  st_policy_free(parent);
  st_policy_free(inner);
}

static void helper_pairs_cannot_cross_grant(void) {
  st_policy_t *parent = shape("wrap * *"), *inner = shape("tool *");
  shell_act_candidate_t table[] = {{"/a/wrap", 7, 11}, {"/b/tool", 7, 22}};
  shell_act_search_t outer = {
      .candidates = table, .count = 2, .path = "/a", .length = 2};
  shell_act_search_t nested = outer;
  nested.path = "/b";
  shell_act_entry_t e = clean;
  e.search = &outer;
  sg_act_access_t empty = {0};
  sg_act_form_t child = {.shape = inner,
                         .executable = 22,
                         .access = &empty,
                         .writes_known = true,
                         .write_fields = 1};
  sg_act_helper_t spec = {
      .field = 1, .forms = &child, .count = 1, .search = &nested};
  sg_act_form_t f = {.shape = parent,
                     .helper = &spec,
                     .raw = 6,
                     .access = &empty,
                     .writes_known = true};
  sg_act_rule_t rule = {.forms = &f, .count = 1};
  const char *s = "wrap tool /a/x";
  sg_act_pair_t pairs[] = {{11, 23}, {12, 22}};
  rule.check_helpers = true;
  rule.pairs = pairs;
  rule.pair_count = 2;
  sg_act_result_t r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.finding == SG_ACT_HELPER &&
        r.executable == 11 && r.helper == 22 && r.report.status == 6);
  pairs[1].wrapper = 11;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "wrap other /a/x";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_UNKNOWN);
  st_policy_free(parent);
  st_policy_free(inner);
}

static void helper_grants_do_not_leak_between_actors(void) {
  st_policy_t *parent = shape("wrap * *"), *inner = shape("tool *");
  shell_act_candidate_t table[] = {{"/a/wrap", 7, 11}, {"/b/tool", 7, 22}};
  shell_act_search_t outer = {
      .candidates = table, .count = 2, .path = "/a", .length = 2};
  shell_act_search_t nested = outer;
  nested.path = "/b";
  shell_act_entry_t e = clean;
  e.search = &outer;
  sg_act_access_t empty = {0};
  sg_act_form_t child = {.shape = inner,
                         .executable = 22,
                         .access = &empty,
                         .writes_known = true,
                         .write_fields = 1};
  sg_act_helper_t spec = {
      .field = 1, .forms = &child, .count = 1, .search = &nested};
  sg_act_form_t f = {.shape = parent,
                     .helper = &spec,
                     .raw = 6,
                     .access = &empty,
                     .writes_known = true};
  sg_act_rule_t rule = {.forms = &f, .count = 1};
  const char *s = "wrap tool /a/x";
  sg_act_pair_t pair = {11, 22};
  rule.check_helpers = true;
  rule.pairs = &pair;
  rule.pair_count = 1;
  sg_act_grant_t grant = {.root = {"/a", 2}, .operations = SG_ACT_WRITE};
  rule.check_helper_access = true;
  rule.helper_grants = &grant;
  rule.helper_grant_count = 1;
  rule.check_access = true;
  sg_act_result_t r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.report.status == 6);
  s = "wrap tool /b/x";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.finding == SG_ACT_ACCESS &&
        r.helper == 22 && r.output_field == 1);
  s = "wrap tool /a/x";
  f.write_fields = 2;
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && !r.helper && r.output_field == 2);
  child.access = NULL;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_UNKNOWN);
  st_policy_free(parent);
  st_policy_free(inner);
}

static void worker_helper_uses_parent_workspace_and_lifetime(void) {
  st_policy_t *parent = shape("wrap * *"), *inner = shape("tool *");
  shell_act_candidate_t table[] = {{"/a/wrap", 7, 11}, {"/b/tool", 7, 22}};
  shell_act_search_t outer = {
      .candidates = table, .count = 2, .path = "/a", .length = 2};
  shell_act_search_t nested = outer;
  nested.path = "/b";
  shell_act_entry_t e = clean;
  e.search = &outer;
  sg_act_access_t empty = {0};
  sg_act_form_t child = {.shape = inner,
                         .executable = 22,
                         .access = &empty,
                         .writes_known = true,
                         .write_fields = 1};
  sg_act_helper_t spec = {
      .field = 1, .forms = &child, .count = 1, .search = &nested};
  sg_act_form_t f = {.shape = parent,
                     .helper = &spec,
                     .raw = 6,
                     .access = &empty,
                     .writes_known = true};
  sg_act_rule_t rule = {.forms = &f, .count = 1};
  sg_act_pair_t pair = {11, 22};
  rule.check_helpers = true;
  rule.pairs = &pair;
  rule.pair_count = 1;
  e.fixed_jobs = true;
  rule.disjoint_outputs = true;
  rule.workspace_access = true;
  sg_act_workspace_t grants[] = {{FIELD(0, 14), {"/a", 2}},
                                 {FIELD(17, 14), {"/a", 2}}};
  rule.workspaces = grants;
  rule.workspace_count = 2;
  const char *s = "wrap tool /a/x & wrap tool /a/x & wait";
  sg_act_result_t r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.finding == SG_ACT_OUTPUT_CONFLICT &&
        r.helper == 22 && r.ordinal == 1);
  s = "wrap tool /a/x & wrap tool /a/y & wait";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  grants[1].root.data = "/b";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_WORKSPACE_ESCAPE && r.helper == 22);
  st_policy_free(parent);
  st_policy_free(inner);
}

static void relative_helper_targets_require_child_context(void) {
  st_policy_t *parent = shape("wrap * *"), *inner = shape("tool *");
  shell_act_candidate_t table[] = {{"/a/wrap", 7, 11}, {"/b/tool", 7, 22}};
  shell_act_search_t outer = {
      .candidates = table, .count = 2, .path = "/a", .length = 2};
  shell_act_search_t nested = outer;
  nested.path = "/b";
  shell_act_entry_t e = clean;
  e.search = &outer;
  sg_act_access_t empty = {0};
  sg_act_form_t child = {.shape = inner,
                         .executable = 22,
                         .access = &empty,
                         .writes_known = true,
                         .write_fields = 1};
  sg_act_helper_t spec = {
      .field = 1, .forms = &child, .count = 1, .search = &nested};
  sg_act_form_t f = {.shape = parent,
                     .helper = &spec,
                     .raw = 6,
                     .access = &empty,
                     .writes_known = true};
  sg_act_rule_t rule = {.forms = &f, .count = 1};
  sg_act_pair_t pair = {11, 22};
  rule.check_helpers = true;
  rule.pairs = &pair;
  rule.pair_count = 1;
  sg_act_grant_t grant = {.root = {"/a", 2}, .operations = SG_ACT_WRITE};
  rule.check_helper_access = true;
  rule.helper_grants = &grant;
  rule.helper_grant_count = 1;
  rule.cwd = (sg_effect_operand_bytes_t){"/a", 2};
  const char *s = "wrap tool x";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_UNKNOWN);
  nested.directory = "/b";
  nested.directory_length = 2;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_MATCH);
  nested.directory = "/a";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  st_policy_free(parent);
  st_policy_free(inner);
}

static void per_pair_grants_cover_transitive_targets(void) {
  st_policy_t *parent = shape("wrap * *"), *inner = shape("tool *");
  shell_act_candidate_t table[] = {{"/a/wrap", 7, 11}, {"/b/tool", 7, 22}};
  shell_act_search_t outer = {
      .candidates = table, .count = 2, .path = "/a", .length = 2};
  shell_act_search_t nested = outer;
  nested.path = "/b";
  shell_act_entry_t e = clean;
  e.search = &outer;
  sg_act_access_t empty = {0};
  sg_act_form_t child = {.shape = inner,
                         .executable = 22,
                         .access = &empty,
                         .writes_known = true,
                         .write_fields = 1};
  sg_act_helper_t spec = {
      .field = 1, .forms = &child, .count = 1, .search = &nested};
  sg_act_form_t f = {.shape = parent,
                     .helper = &spec,
                     .raw = 6,
                     .access = &empty,
                     .writes_known = true};
  sg_act_rule_t rule = {.forms = &f, .count = 1};
  const char *s = "wrap tool /a/x";
  sg_act_pair_t pair = {11, 22};
  rule.check_helpers = true;
  rule.pairs = &pair;
  rule.pair_count = 1;
  sg_act_pair_t pairs[] = {pair, {11, 33}};
  sg_act_grant_t grants[] = {{{"/a", 2}, SG_ACT_WRITE, false},
                             {{"/b", 2}, SG_ACT_WRITE, false}};
  sg_act_scope_t scopes[] = {{grants, 1}, {grants + 1, 1}};
  rule.pairs = pairs;
  rule.pair_count = 2;
  rule.check_helper_access = true;
  rule.pair_scopes = scopes;
  sg_effect_operand_bytes_t target = {"/b/z", 4};
  sg_act_tree_t tree = {
      .start = {"/a/x", 4}, .complete = true, .targets = &target, .count = 1};
  sg_act_walk_t walk = {
      .field = 1, .operations = SG_ACT_WRITE, .trees = &tree, .count = 1};
  sg_act_access_t extra = {.walk = &walk};
  child.access = &extra;
  sg_act_result_t r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.helper == 22 && r.target == 1 &&
        r.denied == SG_ACT_WRITE);
  target.data = "/a/y";
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).complete);
  pairs[1] = pair;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_UNKNOWN);
  st_policy_free(parent);
  st_policy_free(inner);
}

static void setting_updates_preserve_other_axes(void) {
  sg_act_state_t v = {0};
  sg_act_overlay(&v, (sg_act_delta_t){.mask = 3, .on = 3});
  sg_act_overlay(&v, (sg_act_delta_t){.mask = 5, .unknown = 4});
  CHECK(v.written == 7 && v.on == 2 && v.unknown == 4);
  sg_act_overlay(&v, (sg_act_delta_t){.mask = 4, .on = 4});
  CHECK(v.on == 6 && !v.unknown);
}

static void layer_order_is_per_axis(void) {
  sg_act_layers_t l = {0};
  sg_act_overlay(&l.base, (sg_act_delta_t){.mask = 7, .on = 7});
  sg_act_overlay(&l.inherited, (sg_act_delta_t){.mask = 3, .unknown = 2});
  sg_act_overlay(&l.config, (sg_act_delta_t){.mask = 1, .on = 1});
  sg_act_overlay(&l.explicit_values, (sg_act_delta_t){.mask = 2, .on = 2});
  sg_act_state_t s = sg_act_effective(&l, 0, 0);
  CHECK(s.on == 7 && !s.unknown);
  s = sg_act_effective(&l, 1, 0);
  CHECK(s.on == 6);
  sg_act_overlay(&l.config, (sg_act_delta_t){.mask = 2, .unknown = 2});
  s = sg_act_effective(&l, 0, 2);
  CHECK(s.unknown == 2 && s.on == 5);
}

static void unresolved_settings_are_not_authorization(void) {
  sg_act_state_t v = {.written = 7, .on = 1, .unknown = 4};
  uint32_t bad;
  CHECK(sg_act_require(v, 1, 2, &bad) == SG_EFFECT_NO_MATCH && !bad);
  CHECK(sg_act_require(v, 5, 0, &bad) == SG_EFFECT_UNKNOWN && !bad);
  CHECK(sg_act_require(v, 9, 0, &bad) == SG_EFFECT_UNKNOWN);
  CHECK(sg_act_require(v, 6, 1, &bad) == SG_EFFECT_MATCH && bad == 3);
  CHECK(sg_act_require(v, 1, 1, &bad) == SG_EFFECT_UNKNOWN);
}

static void unseen_profile_cannot_inherit_defaults(void) {
  sg_act_choice_t rows[] = {{{"safe", 4}, {.mask = 3, .on = 3}},
                            {{"safe2", 5}, {.mask = 3}}};
  sg_act_values_t map = {.choices = rows, .count = 2, .footprint = 3};
  sg_act_delta_t d;
  CHECK(sg_act_decode(&map, "safe2", 4, &d) == SHELL_DEP_OK && d.on == 3);
  CHECK(sg_act_decode(&map, "safe2", 5, &d) == SHELL_DEP_OK && !d.on &&
        !d.unknown);
  CHECK(sg_act_decode(&map, "saf", 3, &d) == SHELL_DEP_OK && d.unknown == 3);
  rows[1].key.length = 4;
  CHECK(sg_act_decode(&map, "safe", 4, &d) == SHELL_DEP_EUNMODELED);
}

static void settings_need_a_declared_effective_state(void) {
  st_policy_t *p = shape("fetch *");
  sg_act_settings_t cfg = {.defaults = {.mask = 3, .on = 3}, .require_on = 3};
  sg_act_form_t f = {.shape = p, .settings = &cfg, .raw = 18};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .check_settings = true};
  const char *s = "fetch dst";
  sg_act_result_t r = sg_act_evaluate(s, strlen(s), &clean, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.report.status == 18);
  cfg.defaults.on = 1;
  r = sg_act_evaluate(s, strlen(s), &clean, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.finding == SG_ACT_SETTINGS &&
        r.setting_bits == 2 && r.report.status == 18);
  cfg.defaults.unknown = 2;
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_UNKNOWN);
  f.settings = NULL;
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void configuration_precedence_is_not_whole_record_replacement(void) {
  st_policy_t *p = shape("fetch *");
  sg_act_settings_t cfg = {.defaults = {.mask = 3, .on = 3}, .require_on = 3};
  sg_act_form_t f = {.shape = p, .settings = &cfg, .raw = 18};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .check_settings = true};
  const char *s = "fetch dst";
  cfg.inherited = (sg_act_delta_t){.mask = 3, .on = 1};
  cfg.config = (sg_act_delta_t){.mask = 3, .on = 2};
  cfg.env_above_config = 1;
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_NO_MATCH);
  cfg.env_above_config = 2;
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).setting_bits == 3);
  cfg.env_above_config = 1;
  cfg.config_above_options = 1;
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).setting_bits == 1);
  st_policy_free(p);
}

static void profile_field_uses_actual_vector(void) {
  st_policy_t *p = shape("fetch *");
  sg_act_settings_t cfg = {.defaults = {.mask = 3, .on = 3}, .require_on = 3};
  sg_act_form_t f = {.shape = p, .settings = &cfg, .raw = 18};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .check_settings = true};
  sg_act_choice_t choices[] = {{{"strict", 6}, {.mask = 3, .on = 3}},
                               {{"loose", 5}, {.mask = 3, .on = 1}}};
  sg_act_values_t map = {.choices = choices, .count = 2, .footprint = 3};
  cfg.profile = &map;
  cfg.profile_field = 1;
  const char *s = "f(){ fetch \"$@\"; }; f loose";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).setting_bits == 2);
  s = "f(){ fetch \"$@\"; }; f strict";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_NO_MATCH);
  cfg.profile_field = 2;
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void switches_follow_occurrence_order(void) {
  st_policy_t *p = shape("fetch * *");
  sg_act_settings_t cfg = {.defaults = {.mask = 3, .on = 3}, .require_on = 3};
  sg_act_form_t f = {.shape = p, .settings = &cfg, .raw = 18};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .check_settings = true};
  sg_act_option_t options[] = {
      {.word = {"--off", 5}, .delta = {.mask = 3}},
      {.word = {"--on", 4}, .delta = {.mask = 3, .on = 3}}};
  cfg.options = options;
  cfg.option_count = 2;
  const char *s = "fetch --on --off";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).setting_bits == 3);
  s = "fetch --off --on";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_NO_MATCH);
  s = "fetch --bad --on";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_UNKNOWN);
  options[0].word = options[1].word;
  s = "fetch --on dst";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void consumed_option_text_is_data(void) {
  st_policy_t *p = shape("fetch * *");
  sg_act_settings_t cfg = {.defaults = {.mask = 3, .on = 3}, .require_on = 3};
  sg_act_form_t f = {.shape = p, .settings = &cfg, .raw = 18};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .check_settings = true};
  sg_act_choice_t choices[] = {{{"yes", 3}, {.mask = 3, .on = 3}},
                               {{"no", 2}, {.mask = 3}}};
  sg_act_values_t map = {.choices = choices, .count = 2, .footprint = 3};
  sg_act_option_t options[] = {{.word = {"--mode", 6}, .values = &map},
                               {.word = {"--off", 5}, .delta = {.mask = 3}}};
  cfg.options = options;
  cfg.option_count = 2;
  const char *s = "fetch --mode --off";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_UNKNOWN);
  choices[0].key = (sg_effect_operand_bytes_t){"--off", 5};
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_NO_MATCH);
  s = "fetch dst --mode";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void config_is_not_an_explicit_flag(void) {
  st_policy_t *p = shape("fetch * * *");
  sg_act_settings_t cfg = {.defaults = {.mask = 3, .on = 3}, .require_on = 3};
  sg_act_form_t f = {.shape = p, .settings = &cfg, .raw = 18};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .check_settings = true};
  sg_act_choice_t choices[] = {{{"yes", 3}, {.mask = 3, .on = 3}},
                               {{"no", 2}, {.mask = 3}}};
  sg_act_values_t map = {.choices = choices, .count = 2, .footprint = 3};
  sg_act_option_t options[] = {
      {.word = {"--profile", 9}, .values = &map, .configuration = true},
      {.word = {"--on", 4}, .delta = {.mask = 3, .on = 3}}};
  cfg.options = options;
  cfg.option_count = 2;
  const char *s = "fetch --on --profile no";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_NO_MATCH);
  cfg.config_above_options = 2;
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).setting_bits == 2);
  s = "fetch --profile mystery --on";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_UNKNOWN);
  cfg.config_above_options = 0;
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_NO_MATCH);
  st_policy_free(p);
}

static void attached_values_need_an_exact_boundary(void) {
  st_policy_t *p = shape("fetch *");
  sg_act_settings_t cfg = {.defaults = {.mask = 3, .on = 3}, .require_on = 3};
  sg_act_form_t f = {.shape = p, .settings = &cfg, .raw = 18};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .check_settings = true};
  sg_act_choice_t choices[] = {{{"yes", 3}, {.mask = 3, .on = 3}},
                               {{"no", 2}, {.mask = 3}}};
  sg_act_values_t map = {.choices = choices, .count = 2, .footprint = 3};
  sg_act_option_t option = {
      .word = {"--mode", 6}, .values = &map, .equals = true};
  cfg.options = &option;
  cfg.option_count = 1;
  const char *s = "fetch '--mode=no'";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).setting_bits == 3);
  s = "fetch '--modes=no'";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_UNKNOWN);
  s = "fetch '--mode='";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_UNKNOWN);
  option.equals = false;
  s = "fetch '--mode=no'";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void optional_argument_never_swallows_next_switch(void) {
  st_policy_t *p = shape("fetch * *");
  sg_act_settings_t cfg = {.defaults = {.mask = 3, .on = 3}, .require_on = 3};
  sg_act_form_t f = {.shape = p, .settings = &cfg, .raw = 18};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .check_settings = true};
  sg_act_choice_t choices[] = {{{"yes", 3}, {.mask = 3, .on = 3}},
                               {{"no", 2}, {.mask = 3}}};
  sg_act_values_t map = {.choices = choices, .count = 2, .footprint = 3};
  sg_act_option_t opts[] = {
      {.word = {"--mode", 6},
       .values = &map,
       .equals = true,
       .bare = true,
       .delta = {.mask = 3}},
      {.word = {"--on", 4}, .delta = {.mask = 3, .on = 3}}};
  cfg.options = opts;
  cfg.option_count = 2;
  const char *s = "fetch --mode --on";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_NO_MATCH);
  s = "fetch --mode yes";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).setting_bits == 3);
  s = "fetch '--mode=yes' dst";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_NO_MATCH);
  st_policy_free(p);
}

static void terminators_belong_to_the_current_parse_role(void) {
  st_policy_t *p = shape("fetch * * *");
  sg_act_settings_t cfg = {.defaults = {.mask = 3, .on = 3}, .require_on = 3};
  sg_act_form_t f = {.shape = p, .settings = &cfg, .raw = 18};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .check_settings = true};
  sg_act_choice_t choices[] = {{{"yes", 3}, {.mask = 3, .on = 3}},
                               {{"no", 2}, {.mask = 3}}};
  sg_act_values_t map = {.choices = choices, .count = 2, .footprint = 3};
  sg_act_option_t opts[] = {{.word = {"--mode", 6}, .values = &map},
                            {.word = {"--off", 5}, .delta = {.mask = 3}}};
  cfg.options = opts;
  cfg.option_count = 2;
  cfg.stop = (sg_effect_operand_bytes_t){"--", 2};
  const char *s = "fetch dst -- --off";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_NO_MATCH);
  s = "fetch --mode -- --off";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).setting_bits == 3);
  s = "fetch --off -- --mode";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).setting_bits == 3);
  s = "fetch --mode -- dst";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void operand_boundary_respects_consumed_payloads(void) {
  st_policy_t *p = shape("fetch * * *");
  sg_act_settings_t cfg = {.defaults = {.mask = 3, .on = 3}, .require_on = 3};
  sg_act_form_t f = {.shape = p, .settings = &cfg, .raw = 18};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .check_settings = true};
  sg_act_choice_t choices[] = {{{"yes", 3}, {.mask = 3, .on = 3}},
                               {{"no", 2}, {.mask = 3}}};
  sg_act_values_t map = {.choices = choices, .count = 2, .footprint = 3};
  sg_act_option_t opts[] = {{.word = {"--mode", 6}, .values = &map},
                            {.word = {"--off", 5}, .delta = {.mask = 3}}};
  cfg.options = opts;
  cfg.option_count = 2;
  cfg.stop_at_data = true;
  const char *s = "fetch dst --off dst";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_NO_MATCH);
  s = "fetch --mode yes --off";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).setting_bits == 3);
  s = "fetch '' --off dst";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_NO_MATCH);
  cfg.stop_at_data = false;
  s = "fetch dst --off dst";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).setting_bits == 3);
  st_policy_free(p);
}

static void fixed_footer_cannot_complete_a_dangling_option(void) {
  st_policy_t *p = shape("fetch * * *");
  sg_act_settings_t cfg = {.defaults = {.mask = 3, .on = 3}, .require_on = 3};
  sg_act_form_t f = {.shape = p, .settings = &cfg, .raw = 18};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .check_settings = true};
  sg_act_choice_t choices[] = {{{"yes", 3}, {.mask = 3, .on = 3}},
                               {{"no", 2}, {.mask = 3}}};
  sg_act_values_t map = {.choices = choices, .count = 2, .footprint = 3};
  sg_act_option_t option = {
      .word = {"--mode", 6}, .values = &map, .equals = true};
  cfg.options = &option;
  cfg.option_count = 1;
  cfg.skip = 1;
  cfg.footer = 1;
  const char *s = "fetch --bad dst --bad";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_NO_MATCH);
  s = "fetch dst --mode yes";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_UNKNOWN);
  s = "fetch dst '--mode=no' yes";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).setting_bits == 3);
  cfg.skip = 3;
  s = "fetch dst a b";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void replacing_a_profile_removes_prior_unknowns(void) {
  st_policy_t *p = shape("fetch * *");
  sg_act_settings_t cfg = {.defaults = {.mask = 3, .on = 3}, .require_on = 3};
  sg_act_form_t f = {.shape = p, .settings = &cfg, .raw = 18};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .check_settings = true};
  sg_act_choice_t choices[] = {{{"yes", 3}, {.mask = 3, .on = 3}},
                               {{"no", 2}, {.mask = 3}}};
  sg_act_values_t map = {.choices = choices, .count = 2, .footprint = 3};
  sg_act_option_t option = {
      .word = {"--mode", 6}, .values = &map, .equals = true};
  cfg.options = &option;
  cfg.option_count = 1;
  option.configuration = true;
  choices[0].delta = (sg_act_delta_t){.mask = 1, .on = 1};
  const char *s = "fetch '--mode=unknown' '--mode=yes'";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_UNKNOWN);
  option.clear = 3;
  s = "fetch '--mode=unknown' '--mode=yes'";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_NO_MATCH);
  s = "fetch '--mode=yes' '--mode=unknown'";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void first_write_is_not_a_global_freeze(void) {
  st_policy_t *p = shape("fetch * *");
  sg_act_settings_t cfg = {.defaults = {.mask = 3, .on = 3}, .require_on = 3};
  sg_act_form_t f = {.shape = p, .settings = &cfg, .raw = 18};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .check_settings = true};
  sg_act_option_t options[] = {
      {.word = {"--off", 5}, .delta = {.mask = 3}},
      {.word = {"--on", 4}, .delta = {.mask = 3, .on = 3}}};
  cfg.options = options;
  cfg.option_count = 2;
  cfg.first_option = 1;
  const char *s = "fetch --off --on";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).setting_bits == 1);
  s = "fetch --on --off";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).setting_bits == 2);
  options[0].delta.unknown = 1;
  s = "fetch --off --on";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void conflict_policy_sees_aliases(void) {
  st_policy_t *p = shape("fetch * *");
  sg_act_settings_t cfg = {.defaults = {.mask = 3, .on = 3}, .require_on = 3};
  sg_act_form_t f = {.shape = p, .settings = &cfg, .raw = 18};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .check_settings = true};
  sg_act_option_t options[] = {
      {.word = {"--off", 5}, .delta = {.mask = 3}},
      {.word = {"--on", 4}, .delta = {.mask = 3, .on = 3}}};
  cfg.options = options;
  cfg.option_count = 2;
  cfg.reject_conflict = 3;
  const char *s = "fetch --off --on";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_UNKNOWN);
  s = "fetch --on --on";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_NO_MATCH);
  s = "fetch --off --off";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).setting_bits == 3);
  st_policy_free(p);
}

static void cluster_order_changes_effective_settings(void) {
  st_policy_t *p = shape("fetch *");
  sg_act_settings_t cfg = {.defaults = {.mask = 3, .on = 3}, .require_on = 3};
  sg_act_form_t f = {.shape = p, .settings = &cfg, .raw = 18};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .check_settings = true};
  sg_act_option_t opts[] = {{.word = {"-n", 2}, .delta = {.mask = 3}},
                            {.word = {"-y", 2}, .delta = {.mask = 3, .on = 3}}};
  cfg.cluster = true;
  cfg.options = opts;
  cfg.option_count = 2;
  const char *s = "fetch -ny";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_NO_MATCH);
  s = "fetch -yn";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).setting_bits == 3);
  s = "fetch -nzy";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_UNKNOWN);
  cfg.cluster = false;
  s = "fetch -ny";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void cluster_values_are_not_reparsed_as_switches(void) {
  st_policy_t *p = shape("fetch *");
  sg_act_settings_t cfg = {.defaults = {.mask = 3, .on = 3}, .require_on = 3};
  sg_act_form_t f = {.shape = p, .settings = &cfg, .raw = 18};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .check_settings = true};
  sg_act_choice_t choices[] = {{{"yes", 3}, {.mask = 3, .on = 3}},
                               {{"no", 2}, {.mask = 3}}};
  sg_act_values_t map = {.choices = choices, .count = 2, .footprint = 3};
  sg_act_option_t opts[] = {{.word = {"-n", 2}, .delta = {.mask = 3}},
                            {.word = {"-y", 2}, .delta = {.mask = 3, .on = 3}}};
  cfg.cluster = true;
  cfg.options = opts;
  cfg.option_count = 2;
  opts[1].values = &map;
  opts[1].delta = (sg_act_delta_t){0};
  const char *s = "fetch -nyyes";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_NO_MATCH);
  s = "fetch -yno";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).setting_bits == 3);
  s = "fetch -yyn";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_UNKNOWN);
  s = "fetch -ny";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void helper_settings_do_not_borrow_wrapper_defaults(void) {
  st_policy_t *parent = shape("wrap * *"), *inner = shape("tool *");
  shell_act_candidate_t table[] = {{"/a/wrap", 7, 11}, {"/b/tool", 7, 22}};
  shell_act_search_t outer = {
      .candidates = table, .count = 2, .path = "/a", .length = 2};
  shell_act_search_t nested = outer;
  nested.path = "/b";
  shell_act_entry_t e = clean;
  e.search = &outer;
  sg_act_access_t empty = {0};
  sg_act_form_t child = {.shape = inner,
                         .executable = 22,
                         .access = &empty,
                         .writes_known = true,
                         .write_fields = 1};
  sg_act_helper_t spec = {
      .field = 1, .forms = &child, .count = 1, .search = &nested};
  sg_act_form_t f = {.shape = parent,
                     .helper = &spec,
                     .raw = 6,
                     .access = &empty,
                     .writes_known = true};
  sg_act_rule_t rule = {.forms = &f, .count = 1};
  const char *s = "wrap tool /a/x";
  sg_act_pair_t pair = {11, 22};
  rule.check_helpers = true;
  rule.pairs = &pair;
  rule.pair_count = 1;
  sg_act_settings_t parent_cfg = {.defaults = {.mask = 3, .on = 3},
                                  .require_on = 3};
  sg_act_settings_t child_cfg = {.defaults = {.mask = 3, .on = 1},
                                 .require_on = 3};
  rule.check_settings = true;
  f.settings = &parent_cfg;
  child.settings = &child_cfg;
  sg_act_result_t r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.helper == 22 && r.setting_bits == 2 &&
        r.report.status == 6);
  child_cfg.defaults.on = 3;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  child.settings = NULL;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_UNKNOWN);
  st_policy_free(parent);
  st_policy_free(inner);
}

static void export_attribute_belongs_to_the_destination(void) {
  const char *s = "a b c";
  act_jobs_t jobs = {0};
  act_binding_t b = {.name = FIELD(0, 1), .value = FIELD(2, 1)};
  CHECK(act_store(&jobs, s, b) == SHELL_DEP_OK);
  jobs.saved[0].exported = true;
  act_binding_t copy = jobs.saved[0];
  copy.name = FIELD(2, 1);
  CHECK(act_store(&jobs, s, copy) == SHELL_DEP_OK && !jobs.saved[1].exported);
  CHECK(act_declare(&jobs, s, b, 1) == SHELL_DEP_OK && jobs.saved[2].exported);
  act_unbind(&jobs, 1);
  CHECK(act_store(&jobs, s, b) == SHELL_DEP_OK && jobs.saved[0].exported);
}

static void entry_projection_rejects_duplicate_and_special_names(void) {
  const char *s = "MODEyesMODELC_ALL";
  shell_act_initial_t seed[] = {{.name = FIELD(0, 4), .value = FIELD(4, 3)},
                                {.name = FIELD(7, 4), .absent = true}};
  CHECK(act_initial_check(s, 17, seed, 1) == SHELL_DEP_OK);
  CHECK(act_initial_check(s, 17, seed, 2) == SHELL_DEP_EUNMODELED);
  seed[1].name = FIELD(11, 6);
  CHECK(act_initial_check(s, 17, seed, 2) == SHELL_DEP_EUNMODELED);
  seed[0].value.start = UINT32_MAX;
  CHECK(act_initial_check(s, 17, seed, 1) == SHELL_DEP_EUNMODELED);
}

static void inherited_values_feed_the_same_argument_store(void) {
  const char *s = "v=\"$MODE\"; op \"$v\""
                  "MODEyes";
  unsigned n = 18;
  shell_act_entry_t e = clean;
  shell_act_initial_t init = {
      .name = FIELD(n, 4), .value = FIELD(n + 4, 3), .exported = true};
  e.initial = &init;
  e.initial_count = 1;
  e.bank_size = strlen(s);
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, n, &e, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 1 && seen.arg[0] == n + 4);
  init.absent = true;
  CHECK(shell_act_analyze(s, n, &e, observe, &seen, &report) ==
        SHELL_DEP_EUNMODELED);
  init.absent = false;
  init.exported = false;
  CHECK(shell_act_analyze(s, n, &e, observe, &(seen_t){0}, &report) ==
        SHELL_DEP_OK);
}

typedef struct {
  unsigned count, length[8], start[8];
  bool present[8];
} env_seen_t;
static shell_dep_error_t observe_env(const shell_act_request_t *r,
                                     unsigned char *raw, void *opaque) {
  env_seen_t *v = opaque;
  unsigned j = v->count++;
  CHECK(j < 8);
  shell_source_span_t field = {0};
  shell_dep_error_t st =
      shell_act_environment(r, "MODE", 4, v->present + j, &field);
  v->length[j] = field.length;
  v->start[j] = field.start;
  *raw = 0;
  return st;
}
static void launch_environment_reads_dynamic_bindings(void) {
  const char *s = "op; MODE=; op"
                  "MODEyes";
  unsigned n = 13;
  shell_act_entry_t e = clean;
  shell_act_initial_t init = {
      .name = FIELD(n, 4), .value = FIELD(n + 4, 3), .exported = true};
  e.initial = &init;
  e.initial_count = 1;
  e.bank_size = strlen(s);
  env_seen_t seen = {0};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, n, &e, observe_env, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 2 && seen.present[0] && seen.present[1] &&
        seen.length[0] == 3 && !seen.length[1]);
  init.exported = false;
  seen = (env_seen_t){0};
  CHECK(shell_act_analyze(s, n, &e, observe_env, &seen, &report) ==
            SHELL_DEP_OK &&
        !seen.present[0] && !seen.present[1]);
  CHECK(shell_act_analyze(s, n, &clean, observe_env, &seen, &report) ==
        SHELL_DEP_EUNMODELED);
}

static void an_exported_declaration_is_not_an_empty_string(void) {
  act_jobs_t jobs = {0};
  const char *s = "MODEyes";
  CHECK(act_export(&jobs, s, FIELD(0, 4), true) == SHELL_DEP_OK &&
        jobs.bindings == 1 && jobs.saved[0].kind == ACT_BIND_UNSET &&
        jobs.saved[0].exported);
  act_word_t ref = {.role = ACT_NAMED, .bytes = FIELD(0, 4)};
  act_values_t values;
  CHECK(act_expand_bound(&jobs, s, &ref, 1, (shell_act_args_t){0}, NULL,
                         &values) == SHELL_DEP_EUNMODELED);
  CHECK(act_store(&jobs, s,
                  (act_binding_t){.name = FIELD(0, 4), .value = FIELD(4, 3)}) ==
            SHELL_DEP_OK &&
        jobs.saved[0].exported);
  CHECK(act_export(&jobs, s, FIELD(0, 4), false) == SHELL_DEP_OK &&
        !jobs.saved[0].exported && jobs.saved[0].value.length == 3);
}

static void local_attribute_changes_unwind_with_the_frame(void) {
  const char *s = "f(){ local MODE=no; mark MODE; op; }; f; op"
                  "MODEyes";
  unsigned n = 43;
  shell_act_entry_t e = clean;
  shell_act_initial_t init = {
      .name = FIELD(n, 4), .value = FIELD(n + 4, 3), .exported = true};
  e.initial = &init;
  e.initial_count = 1;
  e.bank_size = strlen(s);
  act_program_t p;
  CHECK(act_prepare(s, n, &e, &p) == SHELL_DEP_OK);
  p.ops[1].kind = ACT_ATTRIBUTE;
  p.ops[1].value = 0;
  env_seen_t seen = {0};
  shell_act_report_t report;
  CHECK(act_analyze(&p, observe_env, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 2 && seen.present[0] && seen.start[0] == n + 4 &&
        seen.present[1] && seen.length[1] == 3);
}

static void export_lists_affect_only_reached_bindings(void) {
  const char *s = "export MODE next; op; false && export -n MODE; MODE=yes; "
                  "op; export -n MODE; op"
                  "MODEyes";
  unsigned n = 79;
  shell_act_entry_t e = clean;
  shell_act_initial_t init = {
      .name = FIELD(n, 4), .value = FIELD(n + 4, 3), .exported = true};
  e.initial = &init;
  e.initial_count = 1;
  e.bank_size = strlen(s);
  init.absent = true;
  env_seen_t seen = {0};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, n, &e, observe_env, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 3 && !seen.present[0] && seen.present[1] &&
        !seen.present[2]);
  const char *bad = "export -f MODE";
  CHECK(shell_act_analyze(bad, strlen(bad), &clean, observe_env, &seen,
                          &report) == SHELL_DEP_EUNMODELED);
}

static void export_assignment_uses_expanded_rhs(void) {
  const char *s = "f(){ export MODE=\"$1\"; }; f no; op; export MODE=; op"
                  "MODEyes";
  unsigned n = 52;
  shell_act_entry_t e = clean;
  shell_act_initial_t init = {
      .name = FIELD(n, 4), .value = FIELD(n + 4, 3), .exported = true};
  e.initial = &init;
  e.initial_count = 1;
  e.bank_size = strlen(s);
  init.absent = true;
  env_seen_t seen = {0};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, n, &e, observe_env, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 2 && seen.present[0] && seen.length[0] == 2 &&
        seen.present[1] && !seen.length[1]);
}

static void effective_settings_read_the_live_export(void) {
  const char *s = "fetch x; MODE=no; fetch y"
                  "MODEyes";
  unsigned n = 25;
  shell_act_entry_t e = clean;
  shell_act_initial_t init = {
      .name = FIELD(n, 4), .value = FIELD(n + 4, 3), .exported = true};
  e.initial = &init;
  e.initial_count = 1;
  e.bank_size = strlen(s);
  st_policy_t *p = shape("fetch *");
  sg_act_settings_t cfg = {.defaults = {.mask = 3, .on = 3}, .require_on = 3};
  sg_act_form_t f = {.shape = p, .settings = &cfg, .raw = 18};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .check_settings = true};
  sg_act_choice_t choices[] = {{{"yes", 3}, {.mask = 3, .on = 3}},
                               {{"no", 2}, {.mask = 3}}};
  sg_act_values_t map = {.choices = choices, .count = 2, .footprint = 3};
  sg_act_env_setting_t binding = {.name = {"MODE", 4}, .values = &map};
  cfg.environment = &binding;
  cfg.environment_count = 1;
  sg_act_result_t r = sg_act_evaluate(s, n, &e, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.ordinal == 1 && r.setting_bits == 3);
  init.exported = false;
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_NO_MATCH);
  e.initial_count = 0;
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void empty_mode_need_not_be_absent(void) {
  const char *s = "MODE=; fetch x"
                  "MODEyes";
  unsigned n = 14;
  shell_act_entry_t e = clean;
  shell_act_initial_t init = {
      .name = FIELD(n, 4), .value = FIELD(n + 4, 3), .exported = true};
  e.initial = &init;
  e.initial_count = 1;
  e.bank_size = strlen(s);
  st_policy_t *p = shape("fetch *");
  sg_act_settings_t cfg = {.defaults = {.mask = 3, .on = 3}, .require_on = 3};
  sg_act_form_t f = {.shape = p, .settings = &cfg, .raw = 18};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .check_settings = true};
  sg_act_choice_t choices[] = {{{"yes", 3}, {.mask = 3, .on = 3}},
                               {{"no", 2}, {.mask = 3}}};
  sg_act_values_t map = {.choices = choices, .count = 2, .footprint = 3};
  sg_act_env_setting_t binding = {.name = {"MODE", 4}, .values = &map};
  cfg.environment = &binding;
  cfg.environment_count = 1;
  choices[0].key = (sg_effect_operand_bytes_t){"", 0};
  choices[0].delta.on = 1;
  binding.absent = (sg_act_delta_t){.mask = 3};
  CHECK(sg_act_evaluate(s, n, &e, &rule).setting_bits == 2);
  binding.empty_skips = true;
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_NO_MATCH);
  init.exported = false;
  CHECK(sg_act_evaluate(s, n, &e, &rule).setting_bits == 3);
  st_policy_free(p);
}

static void environment_selector_is_not_a_direct_setting(void) {
  const char *s = "MODE=no; fetch x"
                  "MODEyes";
  unsigned n = 16;
  shell_act_entry_t e = clean;
  shell_act_initial_t init = {
      .name = FIELD(n, 4), .value = FIELD(n + 4, 3), .exported = true};
  e.initial = &init;
  e.initial_count = 1;
  e.bank_size = strlen(s);
  st_policy_t *p = shape("fetch *");
  sg_act_settings_t cfg = {.defaults = {.mask = 3, .on = 3}, .require_on = 3};
  sg_act_form_t f = {.shape = p, .settings = &cfg, .raw = 18};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .check_settings = true};
  sg_act_choice_t choices[] = {{{"yes", 3}, {.mask = 3, .on = 3}},
                               {{"no", 2}, {.mask = 3}}};
  sg_act_values_t map = {.choices = choices, .count = 2, .footprint = 3};
  sg_act_env_setting_t binding = {.name = {"MODE", 4}, .values = &map};
  cfg.environment = &binding;
  cfg.environment_count = 1;
  binding.configuration = true;
  cfg.inherited = (sg_act_delta_t){.mask = 3, .on = 3};
  cfg.env_above_config = 1;
  CHECK(sg_act_evaluate(s, n, &e, &rule).setting_bits == 2);
  binding.configuration = false;
  CHECK(sg_act_evaluate(s, n, &e, &rule).setting_bits == 3);
  st_policy_free(p);
}

static void helper_environment_is_not_implicit(void) {
  st_policy_t *parent = shape("wrap * *"), *inner = shape("tool *");
  shell_act_candidate_t table[] = {{"/a/wrap", 7, 11}, {"/b/tool", 7, 22}};
  shell_act_search_t outer = {
      .candidates = table, .count = 2, .path = "/a", .length = 2};
  shell_act_search_t nested = outer;
  nested.path = "/b";
  shell_act_entry_t e = clean;
  e.search = &outer;
  sg_act_access_t empty = {0};
  sg_act_form_t child = {.shape = inner,
                         .executable = 22,
                         .access = &empty,
                         .writes_known = true,
                         .write_fields = 1};
  sg_act_helper_t spec = {
      .field = 1, .forms = &child, .count = 1, .search = &nested};
  sg_act_form_t f = {.shape = parent,
                     .helper = &spec,
                     .raw = 6,
                     .access = &empty,
                     .writes_known = true};
  sg_act_rule_t rule = {.forms = &f, .count = 1};
  sg_act_pair_t pair = {11, 22};
  rule.check_helpers = true;
  rule.pairs = &pair;
  rule.pair_count = 1;
  sg_act_choice_t choices[] = {{{"yes", 3}, {.mask = 3, .on = 3}},
                               {{"no", 2}, {.mask = 3}}};
  sg_act_values_t map = {.choices = choices, .count = 2, .footprint = 3};
  sg_act_env_setting_t binding = {.name = {"MODE", 4}, .values = &map};
  sg_act_settings_t neutral = {0}, cfg = {.environment = &binding,
                                          .environment_count = 1,
                                          .require_on = 3};
  f.settings = &neutral;
  child.settings = &cfg;
  rule.check_settings = true;
  const char *s = "wrap tool /a/xMODEyes";
  shell_act_initial_t init = {
      .name = FIELD(14, 4), .value = FIELD(18, 3), .exported = true};
  e.initial = &init;
  e.initial_count = 1;
  e.bank_size = strlen(s);
  CHECK(sg_act_evaluate(s, 14, &e, &rule).status == SG_EFFECT_UNKNOWN);
  spec.same_environment = true;
  CHECK(sg_act_evaluate(s, 14, &e, &rule).status == SG_EFFECT_NO_MATCH);
  choices[0].delta.on = 0;
  CHECK(sg_act_evaluate(s, 14, &e, &rule).helper == 22);
  st_policy_free(parent);
  st_policy_free(inner);
}

static void typed_environment_prefix_does_not_touch_parent(void) {
  const char *s = "op; op"
                  "MODEyesno";
  unsigned n = 6;
  shell_act_entry_t e = clean;
  shell_act_initial_t init = {
      .name = FIELD(n, 4), .value = FIELD(n + 4, 3), .exported = true};
  e.initial = &init;
  e.initial_count = 1;
  e.bank_size = strlen(s);
  act_program_t p;
  CHECK(act_prepare(s, n, &e, &p) == SHELL_DEP_OK);
  p.ops[0].environment_name = init.name;
  p.ops[0].prefix.bytes = FIELD(n + 7, 2);
  shell_act_report_t report;
  env_seen_t seen = {0};
  CHECK(act_analyze(&p, observe_env, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 2 && seen.length[0] == 2 && seen.length[1] == 3);
}

static void command_prefix_wins_only_at_its_own_launch(void) {
  const char *s = "f(){ MODE=\"$1\" fetch \"$MODE\"; }; f no; fetch x"
                  "MODEyes";
  unsigned n = 46;
  shell_act_entry_t e = clean;
  shell_act_initial_t init = {
      .name = FIELD(n, 4), .value = FIELD(n + 4, 3), .exported = true};
  e.initial = &init;
  e.initial_count = 1;
  e.bank_size = strlen(s);
  st_policy_t *p = shape("fetch *");
  sg_act_settings_t cfg = {.defaults = {.mask = 3, .on = 3}, .require_on = 3};
  sg_act_form_t f = {.shape = p, .settings = &cfg, .raw = 18};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .check_settings = true};
  sg_act_choice_t choices[] = {{{"yes", 3}, {.mask = 3, .on = 3}},
                               {{"no", 2}, {.mask = 3}}};
  sg_act_values_t map = {.choices = choices, .count = 2, .footprint = 3};
  sg_act_env_setting_t binding = {.name = {"MODE", 4}, .values = &map};
  cfg.environment = &binding;
  cfg.environment_count = 1;
  sg_act_result_t r = sg_act_evaluate(s, n, &e, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && !r.ordinal && r.report.requests == 2);
  choices[0].delta.on = 0;
  choices[1].delta.on = 3;
  r = sg_act_evaluate(s, n, &e, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.ordinal == 1);
  const char *bad = "f(){ true; }; MODE=no f";
  CHECK(sg_act_evaluate(bad, strlen(bad), &clean, &rule).status ==
        SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void unset_removes_both_value_and_export_credit(void) {
  const char *s = "unset -v MODE; MODE=no; fetch x; export MODE; fetch x"
                  "MODEyes";
  unsigned n = 53;
  shell_act_entry_t e = clean;
  shell_act_initial_t init = {
      .name = FIELD(n, 4), .value = FIELD(n + 4, 3), .exported = true};
  e.initial = &init;
  e.initial_count = 1;
  e.bank_size = strlen(s);
  st_policy_t *p = shape("fetch *");
  sg_act_settings_t cfg = {.defaults = {.mask = 3, .on = 3}, .require_on = 3};
  sg_act_form_t f = {.shape = p, .settings = &cfg, .raw = 18};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .check_settings = true};
  sg_act_choice_t choices[] = {{{"yes", 3}, {.mask = 3, .on = 3}},
                               {{"no", 2}, {.mask = 3}}};
  sg_act_values_t map = {.choices = choices, .count = 2, .footprint = 3};
  sg_act_env_setting_t binding = {.name = {"MODE", 4}, .values = &map};
  cfg.environment = &binding;
  cfg.environment_count = 1;
  sg_act_result_t r = sg_act_evaluate(s, n, &e, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.ordinal == 1);
  const char *bad = "f(){ local MODE=no; unset -v MODE; }; f";
  CHECK(sg_act_evaluate(bad, strlen(bad), &clean, &rule).status ==
        SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void local_export_has_a_dynamic_extent(void) {
  const char *s = "g(){ fetch x; }; f(){ local -x MODE=\"$1\"; g; }; f no; g"
                  "MODEyes";
  unsigned n = 55;
  shell_act_entry_t e = clean;
  shell_act_initial_t init = {
      .name = FIELD(n, 4), .value = FIELD(n + 4, 3), .exported = true};
  e.initial = &init;
  e.initial_count = 1;
  e.bank_size = strlen(s);
  st_policy_t *p = shape("fetch *");
  sg_act_settings_t cfg = {.defaults = {.mask = 3, .on = 3}, .require_on = 3};
  sg_act_form_t f = {.shape = p, .settings = &cfg, .raw = 18};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .check_settings = true};
  sg_act_choice_t choices[] = {{{"yes", 3}, {.mask = 3, .on = 3}},
                               {{"no", 2}, {.mask = 3}}};
  sg_act_values_t map = {.choices = choices, .count = 2, .footprint = 3};
  sg_act_env_setting_t binding = {.name = {"MODE", 4}, .values = &map};
  cfg.environment = &binding;
  cfg.environment_count = 1;
  init.exported = false;
  sg_act_result_t r = sg_act_evaluate(s, n, &e, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && !r.ordinal && r.report.requests == 2);
  binding.absent = (sg_act_delta_t){.mask = 3};
  choices[1].delta.on = 3;
  CHECK(sg_act_evaluate(s, n, &e, &rule).ordinal == 1);
  st_policy_free(p);
}

static void alternative_profiles_prove_only_common_axes(void) {
  sg_act_delta_t values[] = {{.mask = 7, .on = 5}, {.mask = 11, .on = 1}};
  sg_act_delta_t joined = sg_act_consensus(values, 2);
  CHECK(joined.mask == 15 && joined.on == 1 && joined.unknown == 12);
  values[1].unknown = 2;
  values[1].on = 0;
  joined = sg_act_consensus(values, 2);
  CHECK(joined.unknown == 15 && !joined.on);
}

static void closed_profile_alternatives(void) {
  st_policy_t *p = shape("fetch *");
  sg_act_settings_t cfg = {.defaults = {.mask = 3, .on = 3}, .require_on = 3};
  sg_act_form_t f = {.shape = p, .settings = &cfg, .raw = 18};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .check_settings = true};
  sg_act_choice_t choices[] = {{{"yes", 3}, {.mask = 3, .on = 3}},
                               {{"no", 2}, {.mask = 3}}};
  sg_act_values_t map = {.choices = choices, .count = 2, .footprint = 3};
  sg_act_option_t option = {
      .word = {"--mode", 6}, .values = &map, .equals = true};
  cfg.options = &option;
  cfg.option_count = 1;
  sg_act_delta_t fallback[] = {{.mask = 3, .on = 3}, {.mask = 3, .on = 1}};
  map.fallback = fallback;
  map.fallback_count = 2;
  const char *s = "fetch '--mode=custom'";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_UNKNOWN);
  s = "fetch '--mode=yes'";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_NO_MATCH);
  fallback[1].on = 3;
  s = "fetch '--mode=custom'";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_NO_MATCH);
  fallback[0].on = fallback[1].on = 2;
  s = "fetch '--mode=custom'";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).setting_bits == 1);
  st_policy_free(p);
}

static void later_segments_do_not_repair_a_failure(void) {
  st_policy_t *p = shape("fetch * * *");
  sg_act_settings_t cfg = {.defaults = {.mask = 3, .on = 3}, .require_on = 3};
  sg_act_form_t f = {.shape = p, .settings = &cfg, .raw = 18};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .check_settings = true};
  sg_act_option_t options[] = {
      {.word = {"--off", 5}, .delta = {.mask = 3}},
      {.word = {"--on", 4}, .delta = {.mask = 3, .on = 3}}};
  cfg.options = options;
  cfg.option_count = 2;
  cfg.segment = (sg_effect_operand_bytes_t){"--next", 6};
  const char *s = "fetch --off --next --on";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).setting_bits == 3);
  s = "fetch --on --next --off";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).setting_bits == 3);
  s = "fetch --on --next dst";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_NO_MATCH);
  s = "fetch --next dst dst";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_UNKNOWN);
  s = "fetch dst dst --next";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void segment_reset_preserves_only_global_options(void) {
  st_policy_t *p = shape("fetch * * *");
  sg_act_settings_t cfg = {.defaults = {.mask = 3, .on = 3}, .require_on = 3};
  sg_act_form_t f = {.shape = p, .settings = &cfg, .raw = 18};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .check_settings = true};
  sg_act_option_t options[] = {
      {.word = {"--off", 5}, .delta = {.mask = 3}},
      {.word = {"--on", 4}, .delta = {.mask = 3, .on = 3}}};
  cfg.options = options;
  cfg.option_count = 2;
  cfg.segment = (sg_effect_operand_bytes_t){"--next", 6};
  cfg.defaults.on = 0;
  const char *s = "fetch --on --next dst";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).setting_bits == 3);
  cfg.global_options = 1;
  s = "fetch --on --next dst";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).setting_bits == 2);
  cfg.global_options = 3;
  s = "fetch --on --next dst";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_NO_MATCH);
  options[1].configuration = true;
  cfg.global_config = 2;
  s = "fetch --on --next dst";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).setting_bits == 1);
  st_policy_free(p);
}

static void effective_mode_may_activate_the_requirement(void) {
  st_policy_t *p = shape("fetch *");
  sg_act_settings_t cfg = {.defaults = {.mask = 3, .on = 3}, .require_on = 3};
  sg_act_form_t f = {.shape = p, .settings = &cfg, .raw = 18};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .check_settings = true};
  sg_act_option_t options[] = {
      {.word = {"--off", 5}, .delta = {.mask = 3}},
      {.word = {"--on", 4}, .delta = {.mask = 3, .on = 3}}};
  cfg.options = options;
  cfg.option_count = 2;
  cfg.defaults = (sg_act_delta_t){.mask = 7};
  cfg.when_on = 4;
  options[1].delta = (sg_act_delta_t){.mask = 4, .on = 4};
  const char *s = "fetch dst";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_NO_MATCH);
  s = "fetch --on";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).setting_bits == 3);
  cfg.defaults.unknown = 4;
  s = "fetch dst";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_UNKNOWN);
  cfg.defaults.on = 3;
  s = "fetch dst";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_NO_MATCH);
  st_policy_free(p);
}

static void profile_selected_by_actual_destination(void) {
  st_policy_t *p = shape("fetch * * *");
  sg_act_settings_t cfg = {.defaults = {.mask = 3, .on = 3}, .require_on = 3};
  sg_act_form_t f = {.shape = p, .settings = &cfg, .raw = 18};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .check_settings = true};
  sg_act_choice_t choices[] = {{{"yes", 3}, {.mask = 3, .on = 3}},
                               {{"no", 2}, {.mask = 3}}};
  sg_act_values_t map = {.choices = choices, .count = 2, .footprint = 3};
  sg_act_option_t options[] = {
      {.word = {"--off", 5}, .delta = {.mask = 3}},
      {.word = {"--on", 4}, .delta = {.mask = 3, .on = 3}}};
  cfg.options = options;
  cfg.option_count = 2;
  cfg.data_profile = &map;
  cfg.data_index = 1;
  const char *s = "fetch --on no dst";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_NO_MATCH);
  s = "fetch dst yes --on";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_NO_MATCH);
  cfg.config_above_options = 3;
  s = "fetch --on no dst";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).setting_bits == 3);
  s = "fetch --on --on --on";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_UNKNOWN);
  cfg.stop = (sg_effect_operand_bytes_t){"--", 2};
  s = "fetch -- --on dst";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_UNKNOWN);
  s = "fetch -- no --on";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).setting_bits == 3);
  st_policy_free(p);
}

static void short_index_is_scoped_and_demand_driven(void) {
  st_policy_t *p = shape("fetch *");
  sg_act_settings_t cfg = {.defaults = {.mask = 3, .on = 3}, .require_on = 3};
  sg_act_form_t f = {.shape = p, .settings = &cfg, .raw = 18};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .check_settings = true};
  sg_act_option_t opts[] = {{.word = {"-n", 2}, .delta = {.mask = 3}},
                            {.word = {"-y", 2}, .delta = {.mask = 3, .on = 3}}};
  cfg.cluster = true;
  cfg.options = opts;
  cfg.option_count = 2;
  sg_act_option_t table[] = {opts[0], opts[1], opts[0]};
  cfg.options = table;
  cfg.option_count = 3;
  const char *s = "fetch -yyyy";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_NO_MATCH);
  s = "fetch -yn";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).status ==
        SG_EFFECT_UNKNOWN);
  table[2].word = (sg_effect_operand_bytes_t){"-z", 2};
  s = "fetch -yn";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).setting_bits == 3);
  s = "fetch -yz";
  CHECK(sg_act_evaluate(s, strlen(s), &clean, &rule).setting_bits == 3);
  st_policy_free(p);
}

static void settings_cost_never_truncates_to_success(void) {
  sg_act_settings_t spec = {.require_on = 3};
  sg_act_option_t opts[] = {{.word = {"-n", 2}, .delta = {.mask = 3}},
                            {.word = {"-y", 2}, .delta = {.mask = 3, .on = 3}}};
  spec.cluster = true;
  spec.options = opts;
  spec.option_count = 2;
  shell_source_span_t field = FIELD(3, 5);
  shell_act_request_t r = {
      .source = "op -ynyy", .command = FIELD(0, 2), .args = {&field, 1}};
  size_t remaining = 1;
  uint32_t bad = 17;
  CHECK(sg_act_settings_eval(&r, &spec, &bad, &remaining) == SHELL_DEP_ETRUNC);
  remaining = 100;
  CHECK(sg_act_settings_eval(&r, &spec, &bad, &remaining) == SHELL_DEP_OK &&
        !bad && remaining < 100);
  remaining = 0;
  field.length = 1;
  CHECK(sg_act_settings_eval(&r, &spec, &bad, &remaining) ==
        SHELL_DEP_EUNMODELED);
}

static void tls_requires_peer_and_name_on_effective_routes(void) {
  const char *s = "f(){ fetch \"$@\"; }; f --profile internal dst"
                  "MODEyes";
  unsigned n = 44;
  shell_act_entry_t e = clean;
  shell_act_initial_t init = {
      .name = FIELD(n, 4), .value = FIELD(n + 4, 3), .exported = true};
  e.initial = &init;
  e.initial_count = 1;
  e.bank_size = strlen(s);
  st_policy_t *p = shape("fetch * * *");
  sg_act_settings_t cfg = {.defaults = {.mask = 3, .on = 3}, .require_on = 3};
  sg_act_form_t f = {.shape = p, .settings = &cfg, .raw = 18};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .check_settings = true};
  sg_act_choice_t choices[] = {{{"yes", 3}, {.mask = 3, .on = 3}},
                               {{"no", 2}, {.mask = 3}}};
  sg_act_values_t map = {.choices = choices, .count = 2, .footprint = 3};
  sg_act_env_setting_t binding = {.name = {"MODE", 4}, .values = &map};
  cfg.environment = &binding;
  cfg.environment_count = 1;
  enum { peer = 1, name = 2, secure = 4, remote = 8 };
  sg_act_choice_t profiles[] = {{{"internal", 8}, {.mask = 15, .on = 15}},
                                {{"weak", 4}, {.mask = 15, .on = 13}}};
  sg_act_values_t catalog = {.choices = profiles, .count = 2, .footprint = 15};
  sg_act_option_t options[] = {
      {.word = {"--profile", 9}, .configuration = true, .values = &catalog},
      {.word = {"--no-name", 9}, .delta = {.mask = name}}};
  sg_act_condition_t clauses[] = {
      {.when_on = secure, .require_on = peer},
      {.when_on = secure | remote, .require_on = name}};
  cfg.require_on = 0;
  cfg.clauses = clauses;
  cfg.clause_count = 2;
  cfg.options = options;
  cfg.option_count = 2;
  CHECK(sg_act_paths(s, n, &e, &rule).complete);
  profiles[0].delta.on = 13;
  sg_act_paths_t paths = sg_act_paths(s, n, &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH && paths.witness.setting_bits == name &&
        !paths.complete);
  profiles[0].delta.on = 15;
  profiles[0].delta.unknown = name;
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_UNKNOWN);
  profiles[0].delta.unknown = 0;
  const char *bad = "fetch --profile internal --no-name";
  CHECK(sg_act_evaluate(bad, strlen(bad), &clean, &rule).setting_bits == name);
  st_policy_free(p);
}

static void directory_requires_exact_sorted_names(void) {
  const char *s = "aab.bc";
  shell_source_span_t names[] = {FIELD(0, 1), FIELD(1, 2), FIELD(4, 2)};
  shell_act_directory_t dir = {.names = names, .count = 3};
  CHECK(act_directory_check(s, 6, &dir) == SHELL_DEP_OK);
  names[1] = names[0];
  CHECK(act_directory_check(s, 6, &dir) == SHELL_DEP_EUNMODELED);
  names[1] = FIELD(3, 1);
  CHECK(act_directory_check(s, 6, &dir) == SHELL_DEP_EUNMODELED);
  names[1].length = UINT32_MAX;
  CHECK(act_directory_check(s, 6, &dir) == SHELL_DEP_EUNMODELED);
}

static void component_match_uses_full_subject(void) {
  const char *s = "a*?ba123bza123b";
  bool matched;
  CHECK(act_component(s, FIELD(0, 4), FIELD(4, 5), &matched) == SHELL_DEP_OK &&
        matched);
  CHECK(act_component(s, FIELD(0, 4), FIELD(4, 6), &matched) == SHELL_DEP_OK &&
        !matched);
  CHECK(act_component(s, FIELD(0, 4), FIELD(9, 6), &matched) == SHELL_DEP_OK &&
        !matched);
  CHECK(act_component("[abc", FIELD(0, 4), FIELD(1, 1), &matched) ==
        SHELL_DEP_EUNMODELED);
}

static void dot_prefix_is_not_a_bracket_member(void) {
  const char *s = "*.x.xa.x.b.*[.]*";
  shell_source_span_t names[] = {FIELD(3, 2), FIELD(5, 3)};
  shell_act_directory_t dir = {.names = names, .count = 2};
  act_values_t values;
  CHECK(act_matches(s, FIELD(0, 3), &dir, false, &values) == SHELL_DEP_OK &&
        values.count == 1 && values.fields[0].start == 5);
  CHECK(act_matches(s, FIELD(0, 3), &dir, true, &values) == SHELL_DEP_OK &&
        values.count == 2 && values.fields[0].start == 3);
  CHECK(act_matches(s, FIELD(10, 2), &dir, false, &values) == SHELL_DEP_OK &&
        values.count == 1);
  CHECK(act_matches(s, FIELD(12, 4), &dir, false, &values) == SHELL_DEP_OK &&
        !values.count);
}

static void failglob_precedes_nullglob_without_a_launch(void) {
  act_values_t fields = {0};
  shell_source_span_t word = FIELD(7, 3);
  CHECK(act_glob_finish(word, 0, &fields) == SHELL_ACT_RETAINED &&
        fields.count == 1 && fields.fields[0].start == 7);
  fields.count = 0;
  CHECK(act_glob_finish(word, SHELL_ACT_NULL, &fields) == SHELL_ACT_OMITTED &&
        !fields.count);
  CHECK(act_glob_finish(word, SHELL_ACT_NULL | SHELL_ACT_FAIL, &fields) ==
            SHELL_ACT_FAILED &&
        !fields.count);
  CHECK(act_glob_finish(word, SHELL_ACT_OFF | SHELL_ACT_FAIL, &fields) ==
            SHELL_ACT_DISABLED &&
        fields.count == 1);
  CHECK(act_glob_finish(word, SHELL_ACT_FAIL, &fields) == SHELL_ACT_MATCHED);
}

static void fallback_spelling_is_not_a_real_match(void) {
  const char *s = "x*"
                  "x*y";
  unsigned n = 2;
  shell_source_span_t names[] = {FIELD(2, 2), FIELD(4, 1)};
  shell_act_directory_t dir = {.names = names, .count = 2};
  act_values_t values;
  shell_act_glob_t event;
  CHECK(act_glob_word(s, FIELD(0, 2), &dir, 0, &values, &event) ==
            SHELL_DEP_OK &&
        event.action == SHELL_ACT_MATCHED && event.matches == 1 &&
        event.count == 1 && values.fields[0].start == n);
  dir.names++;
  dir.count--;
  CHECK(
      act_glob_word(s, FIELD(0, 2), &dir, 0, &values, &event) == SHELL_DEP_OK &&
      !event.matches && event.count == 1 && event.action == SHELL_ACT_RETAINED);
  CHECK(act_glob_word(s, FIELD(0, 2), &dir, SHELL_ACT_NULL, &values, &event) ==
            SHELL_DEP_OK &&
        !event.count && !event.matches);
}

static void omissions_preserve_boundaries_inside_a_vector(void) {
  const char *s = "A*z*B"
                  "xy";
  unsigned n = 5;
  shell_source_span_t names[] = {FIELD(5, 1), FIELD(6, 1)};
  shell_act_directory_t dir = {.names = names, .count = 2};
  act_word_t words[] = {{.bytes = FIELD(0, 1)},
                        {.role = ACT_PATHNAME, .bytes = FIELD(1, 1)},
                        {.role = ACT_PATHNAME, .bytes = FIELD(2, 2)},
                        {.bytes = FIELD(4, 1)}};
  act_globs_t output;
  act_jobs_t jobs = {0};
  CHECK(act_glob_args(s, &jobs, words, 4, (shell_act_args_t){0}, NULL, &dir,
                      SHELL_ACT_NULL, NULL, &output) == SHELL_DEP_OK);
  CHECK(output.used == 2 && output.values.count == 4 &&
        output.values.fields[1].start == n && output.events[1].first == 3 &&
        output.events[1].word == 3 && !output.events[1].count);
  CHECK(act_glob_args(s, &jobs, words, 4, (shell_act_args_t){0}, NULL, &dir,
                      SHELL_ACT_FAIL, NULL, &output) == SHELL_DEP_OK &&
        output.failed && output.values.count == 0);
}

static void typed_globs_reach_the_existing_model(void) {
  const char *s = "op a"
                  "ab";
  unsigned n = 4;
  shell_source_span_t names[] = {FIELD(4, 1), FIELD(5, 1)};
  shell_act_directory_t dir = {.names = names, .count = 2};
  act_program_t p;
  CHECK(act_compile(s, n, &p) == SHELL_DEP_OK);
  p.source = "op *ab";
  p.directory = &dir;
  p.words[0].role = ACT_PATHNAME;
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 1 && seen.arg[0] == n && seen.globs[0] == 1 &&
        seen.fields[0] == 2);
  p.options = SHELL_ACT_OFF;
  seen = (seen_t){0};
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.arg[0] == 3 && seen.fields[0] == 1);
}

static void failed_glob_is_not_a_nonzero_tool(void) {
  const char *s = "op a || recover"
                  "xy";
  unsigned n = 15;
  shell_source_span_t names[] = {FIELD(15, 1), FIELD(16, 1)};
  shell_act_directory_t dir = {.names = names, .count = 2};
  act_program_t p;
  CHECK(act_compile(s, n, &p) == SHELL_DEP_OK);
  dir.count = 0;
  p.source = "op * || recoverxy";
  p.directory = &dir;
  p.words[0].role = ACT_PATHNAME;
  p.options = SHELL_ACT_FAIL;
  p.single_input = true;
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        !seen.count && report.aborted && report.status == 1 &&
        report.glob_failed && report.failed_glob.start == 3);
  p.single_input = false;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_EUNMODELED);
}

static void pathname_admission_rejects_mixed_expansion(void) {
  CHECK(act_pattern_word("a*.?", FIELD(0, 4)));
  CHECK(act_pattern_word("[!ab]*", FIELD(0, 6)));
  const char *bad[] = {"[a-z]", "*.x/abc", "*.x$y", "*~",
                       "'a*'",  "name",    "a[",    "*{x,y}"};
  for (unsigned i = 0; i < sizeof bad / sizeof *bad; ++i)
    CHECK(!act_pattern_word(bad[i], FIELD(0, strlen(bad[i]))));
}

static void public_globs_use_bank_values_not_host_files(void) {
  const char *s = "op *.x"
                  "a.xb.x";
  unsigned n = 6;
  shell_source_span_t names[] = {FIELD(6, 3), FIELD(9, 3)};
  shell_act_directory_t dir = {.names = names, .count = 2};
  shell_act_entry_t e = clean;
  e.directory = &dir;
  e.bank_size = strlen(s);
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, n, &e, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 1 && seen.arg[0] == n && seen.fields[0] == 2);
  CHECK(shell_act_analyze(s, n, &clean, observe, &seen, &report) ==
        SHELL_DEP_EUNMODELED);
  dir.count = 0;
  e.glob_options = SHELL_ACT_FAIL;
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, n, &e, observe, &seen, &report) == SHELL_DEP_OK &&
        !seen.count && report.glob_failed && report.status == 1);
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_UTF8;
  CHECK(shell_act_analyze(s, n, &e, observe, &seen, &report) ==
        SHELL_DEP_EUNMODELED);
}

static void a_quoted_star_is_not_a_fallback(void) {
  const char *s = "op *.x"
                  "a.xb.x";
  unsigned n = 6;
  shell_source_span_t names[] = {FIELD(6, 3), FIELD(9, 3)};
  shell_act_directory_t dir = {.names = names, .count = 2};
  shell_act_entry_t e = clean;
  e.directory = &dir;
  e.bank_size = strlen(s);
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  dir.count = 0;
  st_policy_t *p = shape("op *");
  sg_act_form_t f = {.shape = p, .destructive = true};
  sg_act_rule_t rule = {.check_globs = true, .forms = &f, .count = 1};
  sg_act_result_t r = sg_act_evaluate(s, n, &e, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.finding == SG_ACT_UNMATCHED &&
        r.pattern.start == 3);
  const char *quoted = "op '*.x'";
  CHECK(sg_act_evaluate(quoted, strlen(quoted), &clean, &rule).status ==
        SG_EFFECT_NO_MATCH);
  dir.count = 1;
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_NO_MATCH);
  e.glob_options = SHELL_ACT_OFF;
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_MATCH);
  st_policy_free(p);
}

static void nullglob_needs_empty_safe_actual_form(void) {
  const char *s = "op *.z"
                  "a.xb.x";
  unsigned n = 6;
  shell_source_span_t names[] = {FIELD(6, 3), FIELD(9, 3)};
  shell_act_directory_t dir = {.names = names, .count = 2};
  shell_act_entry_t e = clean;
  e.directory = &dir;
  e.bank_size = strlen(s);
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  st_policy_t *empty = shape("op"), *one = shape("op *");
  sg_act_form_t f[] = {{.shape = empty, .destructive = true, .raw = 18},
                       {.shape = one, .destructive = true, .empty_safe = true}};
  sg_act_rule_t rule = {.check_globs = true, .forms = f, .count = 2};
  e.glob_options = SHELL_ACT_NULL;
  sg_act_result_t r = sg_act_evaluate(s, n, &e, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.report.status == 18);
  f[0].empty_safe = true;
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_NO_MATCH);
  e.glob_options = 0;
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_MATCH);
  e.glob_options = SHELL_ACT_FAIL | SHELL_ACT_NULL;
  sg_act_paths_t paths = sg_act_paths(s, n, &e, &rule);
  CHECK(paths.complete && paths.aborted[0] == 2 && !paths.max_requests);
  st_policy_free(empty);
  st_policy_free(one);
}

static void typed_mode_write_is_worker_local(void) {
  const char *s = "f(){ true; op *.z; }; f & wait; op *.z"
                  "a.xb.x";
  unsigned n = 38;
  shell_source_span_t names[] = {FIELD(38, 3), FIELD(41, 3)};
  shell_act_directory_t dir = {.names = names, .count = 2};
  shell_act_entry_t e = clean;
  e.directory = &dir;
  e.bank_size = strlen(s);
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  act_program_t p;
  e.fixed_jobs = true;
  CHECK(act_prepare(s, n, &e, &p) == SHELL_DEP_OK);
  p.ops[0].kind = ACT_GLOB_SET;
  p.ops[0].value = SHELL_ACT_NULL;
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 2 && !seen.fields[0] && seen.fields[1] == 1 &&
        !report.glob_options);
}

static void multi_option_test_has_real_failure_status(void) {
  const char *s = "set -e; true; op *.z"
                  "a.xb.x";
  unsigned n = 20;
  shell_source_span_t names[] = {FIELD(20, 3), FIELD(23, 3)};
  shell_act_directory_t dir = {.names = names, .count = 2};
  shell_act_entry_t e = clean;
  e.directory = &dir;
  e.bank_size = strlen(s);
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  act_program_t p;
  CHECK(act_prepare(s, n, &e, &p) == SHELL_DEP_OK);
  p.ops[0].kind = ACT_GLOB_TEST;
  p.ops[0].value = SHELL_ACT_NULL | SHELL_ACT_DOT;
  p.options = SHELL_ACT_NULL;
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        report.aborted && report.status == 1 && !seen.count);
  p.ops[0].negated = true;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        !report.aborted && seen.count == 1);
}

static void shopt_changes_are_not_lexical_defaults(void) {
  const char *s = "false && shopt -s nullglob; op *.z; shopt -s nullglob "
                  "dotglob; op *.z; op *.x; shopt -u nullglob; op *.z"
                  ".a.xb.x";
  unsigned n = 104;
  shell_source_span_t names[] = {FIELD(104, 4), FIELD(108, 3)};
  shell_act_directory_t dir = {.names = names, .count = 2};
  shell_act_entry_t e = clean;
  e.directory = &dir;
  e.bank_size = strlen(s);
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, n, &e, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 4 && seen.fields[0] == 1 && !seen.fields[1] &&
        seen.fields[2] == 2 && seen.fields[3] == 1 &&
        report.glob_options == SHELL_ACT_DOT);
  const char *bad = "shopt -s globstar";
  CHECK(shell_act_analyze(bad, strlen(bad), &clean, observe, &seen, &report) ==
        SHELL_DEP_EUNMODELED);
}

static void quiet_option_tests_control_reachability(void) {
  const char *s =
      "set -e; shopt -s nullglob; shopt -q dotglob nullglob || op fallback; ! "
      "shopt -q failglob && op *.z; shopt -q failglob; op skipped"
      "a.xb.x";
  unsigned n = 129;
  shell_source_span_t names[] = {FIELD(129, 3), FIELD(132, 3)};
  shell_act_directory_t dir = {.names = names, .count = 2};
  shell_act_entry_t e = clean;
  e.directory = &dir;
  e.bank_size = strlen(s);
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, n, &e, observe, &seen, &report) == SHELL_DEP_OK &&
        report.aborted && report.status == 1 && seen.count == 2 &&
        !seen.fields[1]);
}

static void noglob_disables_even_failglob(void) {
  const char *s =
      "shopt -s nullglob failglob; set -f; op *.z; set +f; op *.z; op skipped"
      "a.xb.x";
  unsigned n = 70;
  shell_source_span_t names[] = {FIELD(70, 3), FIELD(73, 3)};
  shell_act_directory_t dir = {.names = names, .count = 2};
  shell_act_entry_t e = clean;
  e.directory = &dir;
  e.bank_size = strlen(s);
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, n, &e, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 1 && seen.fields[0] == 1 && report.glob_failed &&
        report.status == 1);
}

static void named_noglob_control_uses_set_state(void) {
  const char *s = "set -o noglob; shopt -qo noglob && op *.x; set +o noglob; "
                  "shopt -qo noglob || op *.x"
                  "a.xb.x";
  unsigned n = 84;
  shell_source_span_t names[] = {FIELD(84, 3), FIELD(87, 3)};
  shell_act_directory_t dir = {.names = names, .count = 2};
  shell_act_entry_t e = clean;
  e.directory = &dir;
  e.bank_size = strlen(s);
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, n, &e, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 2 && seen.fields[0] == 1 && seen.fields[1] == 2 &&
        !report.glob_options);
}

static void local_dash_restores_only_set_flags(void) {
  const char *s = "f(){ local -; set -f; shopt -s nullglob; op *.x; return 3; "
                  "}; f; op *.x; op *.z"
                  "a.xb.x";
  unsigned n = 79;
  shell_source_span_t names[] = {FIELD(79, 3), FIELD(82, 3)};
  shell_act_directory_t dir = {.names = names, .count = 2};
  shell_act_entry_t e = clean;
  e.directory = &dir;
  e.bank_size = strlen(s);
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, n, &e, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 3 && seen.fields[0] == 1 && seen.fields[1] == 2 &&
        !seen.fields[2] && report.glob_options == SHELL_ACT_NULL);
}

static void temporary_mode_changes_remain_observable(void) {
  const char *s = "false && set -f; shopt -s nullglob; shopt -u nullglob"
                  "a.xb.x";
  unsigned n = 53;
  shell_source_span_t names[] = {FIELD(53, 3), FIELD(56, 3)};
  shell_act_directory_t dir = {.names = names, .count = 2};
  shell_act_entry_t e = clean;
  e.directory = &dir;
  e.bank_size = strlen(s);
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  sg_act_rule_t rule = {.forbidden_glob_options = SHELL_ACT_OFF};
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_NO_MATCH);
  rule.forbidden_glob_options = SHELL_ACT_NULL;
  sg_act_result_t r = sg_act_evaluate(s, n, &e, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.finding == SG_ACT_GLOB_MODE &&
        r.site.start == 17 && !r.report.glob_options);
}

static void helper_fallback_requires_the_child_contract(void) {
  st_policy_t *parent = shape("wrap * *"), *inner = shape("tool *");
  shell_act_candidate_t table[] = {{"/a/wrap", 7, 11}, {"/b/tool", 7, 22}};
  shell_act_search_t outer = {
      .candidates = table, .count = 2, .path = "/a", .length = 2};
  shell_act_search_t nested = outer;
  nested.path = "/b";
  shell_act_entry_t e = clean;
  e.search = &outer;
  sg_act_access_t empty = {0};
  sg_act_form_t child = {.shape = inner,
                         .executable = 22,
                         .access = &empty,
                         .writes_known = true,
                         .write_fields = 1};
  sg_act_helper_t spec = {
      .field = 1, .forms = &child, .count = 1, .search = &nested};
  sg_act_form_t f = {.shape = parent,
                     .helper = &spec,
                     .raw = 6,
                     .access = &empty,
                     .writes_known = true};
  sg_act_rule_t rule = {.forms = &f, .count = 1};
  const char *s = "wrap tool *.z"
                  "a.x";
  unsigned n = 13;
  shell_source_span_t names[] = {FIELD(13, 3)};
  shell_act_directory_t dir = {.names = names, .count = 1};
  e.directory = &dir;
  e.bank_size = strlen(s);
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  rule.check_globs = true;
  child.destructive = true;
  sg_act_pair_t pair = {11, 22};
  rule.check_helpers = true;
  rule.pairs = &pair;
  rule.pair_count = 1;
  sg_act_result_t r = sg_act_evaluate(s, n, &e, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.helper == 22 && r.pattern.start == 10);
  child.destructive = false;
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_NO_MATCH);
  f.destructive = true;
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_NO_MATCH);
  st_policy_free(parent);
  st_policy_free(inner);
}

static void a_required_pattern_cannot_be_forged_by_literal_output(void) {
  const char *s = "op a.x"
                  "a.x";
  unsigned n = 6;
  shell_source_span_t names[] = {FIELD(6, 3)};
  shell_act_directory_t dir = {.names = names, .count = 1};
  shell_act_entry_t e = clean;
  e.directory = &dir;
  e.bank_size = strlen(s);
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  st_policy_t *p = shape("op *");
  sg_act_form_t f = {.shape = p, .destructive = true};
  sg_act_rule_t rule = {.check_globs = true, .forms = &f, .count = 1};
  f.require_pattern = true;
  CHECK(sg_act_evaluate(s, n, &e, &rule).finding == SG_ACT_PATTERN_MISSING);
  s = "op *.xa.x";
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_NO_MATCH);
  f.require_pattern = false;
  s = "op a.xa.x";
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_NO_MATCH);
  st_policy_free(p);
}

static void pattern_limit_is_per_occurrence(void) {
  const char *s = "op *.x"
                  "a.xb.x";
  unsigned n = 6;
  shell_source_span_t names[] = {FIELD(6, 3), FIELD(9, 3)};
  shell_act_directory_t dir = {.names = names, .count = 2};
  shell_act_entry_t e = clean;
  e.directory = &dir;
  e.bank_size = strlen(s);
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  st_policy_t *p = shape("op * *");
  sg_act_form_t f = {.shape = p, .destructive = true};
  sg_act_rule_t rule = {.check_globs = true, .forms = &f, .count = 1};
  f.pattern_limit = 1;
  CHECK(sg_act_evaluate(s, n, &e, &rule).finding == SG_ACT_PATTERN_LIMIT);
  const char *pair = "op a* b*a.xb.x";
  names[0].start = 8;
  names[1].start = 11;
  e.bank_size = strlen(pair);
  CHECK(sg_act_evaluate(pair, 8, &e, &rule).status == SG_EFFECT_NO_MATCH);
  st_policy_free(p);
}

static void repeated_pattern_spends_the_field_budget_twice(void) {
  const char *s = "op a* a* fixed"
                  "a.xb.x";
  unsigned n = 14;
  shell_source_span_t names[] = {FIELD(14, 3), FIELD(17, 3)};
  shell_act_directory_t dir = {.names = names, .count = 2};
  shell_act_entry_t e = clean;
  e.directory = &dir;
  e.bank_size = strlen(s);
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  st_policy_t *p = shape("op * * *");
  sg_act_form_t f = {.shape = p, .destructive = true};
  sg_act_rule_t rule = {.check_globs = true, .forms = &f, .count = 1};
  f.pattern_limit = 1;
  rule.match_budget = 1;
  sg_act_result_t r = sg_act_evaluate(s, n, &e, &rule);
  CHECK(r.finding == SG_ACT_PATTERN_LIMIT && r.pattern.start == 6);
  rule.match_budget = 2;
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_NO_MATCH);
  st_policy_free(p);
}

static void dash_path_is_not_ordinary_data_by_default(void) {
  const char *s = "op *.x"
                  "-a.xb.x";
  unsigned n = 6;
  shell_source_span_t names[] = {FIELD(6, 4), FIELD(10, 3)};
  shell_act_directory_t dir = {.names = names, .count = 2};
  shell_act_entry_t e = clean;
  e.directory = &dir;
  e.bank_size = strlen(s);
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  st_policy_t *p = shape("op * *");
  sg_act_form_t f = {.shape = p, .destructive = true};
  sg_act_rule_t rule = {.check_globs = true, .forms = &f, .count = 1};
  f.dash_sensitive = true;
  sg_act_result_t r = sg_act_evaluate(s, n, &e, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.finding == SG_ACT_PATTERN_OPTION &&
        r.output_field == 1);
  const char *literal = "op -a.x b.x";
  CHECK(sg_act_evaluate(literal, strlen(literal), &clean, &rule).status ==
        SG_EFFECT_NO_MATCH);
  st_policy_free(p);
}

static void glob_cannot_mint_its_own_delimiter(void) {
  const char *s = "op -- -*"
                  "-a";
  unsigned n = 8;
  shell_source_span_t names[] = {FIELD(8, 2)};
  shell_act_directory_t dir = {.names = names, .count = 1};
  shell_act_entry_t e = clean;
  e.directory = &dir;
  e.bank_size = strlen(s);
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  st_policy_t *p = shape("op * *");
  sg_act_form_t f = {.shape = p, .destructive = true};
  sg_act_rule_t rule = {.check_globs = true, .forms = &f, .count = 1};
  f.dash_sensitive = true;
  f.marker = 1;
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_NO_MATCH);
  const char *made = "op -*---a";
  names[0] = FIELD(5, 2);
  shell_source_span_t entries[] = {names[0], FIELD(7, 2)};
  dir.names = entries;
  dir.count = 2;
  e.bank_size = strlen(made);
  CHECK(sg_act_evaluate(made, 5, &e, &rule).status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void pattern_cannot_absorb_a_fixed_footer(void) {
  const char *s = "op *.x"
                  "a.xb.x";
  unsigned n = 6;
  shell_source_span_t names[] = {FIELD(6, 3), FIELD(9, 3)};
  shell_act_directory_t dir = {.names = names, .count = 2};
  shell_act_entry_t e = clean;
  e.directory = &dir;
  e.bank_size = strlen(s);
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  st_policy_t *p = shape("op * *");
  sg_act_form_t f = {.shape = p, .destructive = true};
  sg_act_rule_t rule = {.check_globs = true, .forms = &f, .count = 1};
  f.footer = 1;
  CHECK(sg_act_evaluate(s, n, &e, &rule).finding == SG_ACT_PATTERN_WINDOW);
  const char *s2 = "op a* suffix"
                   "a.xb.x";
  names[0].start = 12;
  names[1].start = 15;
  e.bank_size = strlen(s2);
  CHECK(sg_act_evaluate(s2, 12, &e, &rule).status == SG_EFFECT_NO_MATCH);
  st_policy_free(p);
}

static void interval_projection_keeps_the_original_pattern(void) {
  act_trace_t trace = {
      .count = 2,
      .events = {{.first = 0, .count = 1, .action = SHELL_ACT_RETAINED},
                 {.first = 1,
                  .count = 3,
                  .matches = 3,
                  .action = SHELL_ACT_MATCHED,
                  .pattern = FIELD(5, 2)}}};
  act_globs_t out = {.values = {.count = 2}};
  CHECK(act_project_globs(&trace, 2, 2, 3, &out) == SHELL_DEP_OK &&
        out.used == 1);
  CHECK(out.events[0].matches == 2 && out.events[0].original == 3 &&
        out.events[0].first == 2 && out.events[0].word == 3 &&
        out.events[0].pattern.start == 5);
  CHECK(act_project_globs(&trace, 0, 1, 1, &out) == SHELL_DEP_OK &&
        out.used == 2 && out.events[1].action == SHELL_ACT_RETAINED);
}

static void an_empty_vector_can_have_multiple_omissions(void) {
  act_trace_t trace = {
      .count = 2,
      .events = {{.action = SHELL_ACT_OMITTED}, {.action = SHELL_ACT_OMITTED}}};
  act_globs_t out = {0};
  CHECK(act_forward(&trace, 0, (act_word_t){.role = ACT_VECTOR, .index = 1},
                    (shell_act_args_t){0}, 0, 2, &out) == SHELL_DEP_OK &&
        out.used == 2 && out.events[0].word == 2);
  out.used = SHELL_ACT_ARGS;
  CHECK(act_forward(&trace, 0, (act_word_t){.role = ACT_VECTOR, .index = 1},
                    (shell_act_args_t){0}, 0, 2, &out) == SHELL_DEP_ETRUNC);
}

static void copied_vector_does_not_change_filename_roles(void) {
  const char *s = "abc";
  shell_source_span_t bytes[] = {FIELD(0, 1), FIELD(1, 1), FIELD(2, 1)};
  act_frame_t frame = {.offset = 1,
                       .trace = {.count = 1,
                                 .events = {{.action = SHELL_ACT_MATCHED,
                                             .count = 3,
                                             .matches = 3,
                                             .original = 3}}}};
  act_jobs_t jobs = {0};
  act_globs_t out;
  act_word_t words[] = {{.role = ACT_INDEX, .index = 2},
                        {.role = ACT_VECTOR, .index = 1}};
  CHECK(act_glob_args(s, &jobs, words, 2, (shell_act_args_t){bytes + 1, 2},
                      NULL, NULL, 0, &frame, &out) == SHELL_DEP_OK &&
        out.used == 2 && out.values.count == 3);
  CHECK(out.events[0].matches == 1 && out.events[1].matches == 2 &&
        out.events[1].first == 1 && out.events[0].original == 3);
}

static void typed_replacement_retires_stale_pattern_evidence(void) {
  const char *s =
      "f(){ set -- a; op \"$@\"; shift; op \"$@\"; set -- safe; op \"$@\"; }; f"
      "a.xb.x";
  unsigned n = 66;
  shell_source_span_t names[] = {FIELD(66, 3), FIELD(69, 3)};
  shell_act_directory_t dir = {.names = names, .count = 2};
  shell_act_entry_t e = clean;
  e.directory = &dir;
  e.bank_size = strlen(s);
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  act_program_t p;
  CHECK(act_prepare(s, n, &e, &p) == SHELL_DEP_OK);
  char bank[256];
  memcpy(bank, s, strlen(s) + 1);
  p.source = bank;
  act_word_t *w = p.words + p.ops[0].words + 1;
  bank[w->bytes.start] = '*';
  w->role = ACT_PATHNAME;
  p.directory = &dir;
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 3 && seen.fields[0] == 2 && seen.fields[1] == 1 &&
        seen.globs[1] == 1 && !seen.globs[2]);
}

static void set_glob_guard_binds_the_replaced_frame(void) {
  const char *s = "f(){ set -- *.x; (( $# )) && op \"$@\"; }; f ignored"
                  "a.xb.x";
  unsigned n = 50;
  shell_source_span_t names[] = {FIELD(50, 3), FIELD(53, 3)};
  shell_act_directory_t dir = {.names = names, .count = 2};
  shell_act_entry_t e = clean;
  e.directory = &dir;
  e.bank_size = strlen(s);
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  st_policy_t *p = shape("op * *");
  sg_act_form_t f = {.shape = p, .destructive = true};
  sg_act_rule_t rule = {.check_globs = true, .forms = &f, .count = 1};
  f.require_pattern = true;
  sg_act_result_t r = sg_act_evaluate(s, n, &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.report.requests == 1);
  dir.count = 0;
  e.glob_options = SHELL_ACT_NULL;
  r = sg_act_evaluate(s, n, &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && !r.report.requests &&
        r.report.status == 1);
  e.glob_options = 0;
  st_policy_free(p);
  p = shape("op *");
  f.shape = p;
  CHECK(sg_act_evaluate(s, n, &e, &rule).finding == SG_ACT_UNMATCHED);
  st_policy_free(p);
}

static void nested_forwarding_keeps_omission_credit_local(void) {
  const char *s = "g(){ op \"$@\"; }; f(){ set -- *.z; g \"$@\"; }; f"
                  "a.xb.x";
  unsigned n = 46;
  shell_source_span_t names[] = {FIELD(46, 3), FIELD(49, 3)};
  shell_act_directory_t dir = {.names = names, .count = 2};
  shell_act_entry_t e = clean;
  e.directory = &dir;
  e.bank_size = strlen(s);
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  st_policy_t *p = shape("op");
  sg_act_form_t f = {.shape = p, .destructive = true};
  sg_act_rule_t rule = {.check_globs = true, .forms = &f, .count = 1};
  e.glob_options = SHELL_ACT_NULL;
  sg_act_result_t r = sg_act_evaluate(s, n, &e, &rule);
  CHECK(r.finding == SG_ACT_UNMATCHED && r.report.calls == 2);
  f.empty_safe = true;
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_NO_MATCH);
  st_policy_free(p);
}

static void function_glob_expansion_precedes_call(void) {
  const char *s = "f(){ op \"$@\"; }; f *.x; f *.z; op end"
                  "a.xb.x";
  unsigned n = 37;
  shell_source_span_t names[] = {FIELD(37, 3), FIELD(40, 3)};
  shell_act_directory_t dir = {.names = names, .count = 2};
  shell_act_entry_t e = clean;
  e.directory = &dir;
  e.bank_size = strlen(s);
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  seen_t seen = {0};
  shell_act_report_t report;
  e.glob_options = SHELL_ACT_FAIL;
  CHECK(shell_act_analyze(s, n, &e, observe, &seen, &report) == SHELL_DEP_OK &&
        report.glob_failed && report.calls == 1 && seen.count == 1 &&
        seen.fields[0] == 2 && seen.globs[0] == 1);
}

static void scalar_copy_keeps_the_unmatched_origin(void) {
  const char *s = "f(){ local x=\"$1\"; v=\"$x\"; op \"$v\"; }; f *.z"
                  "a.xb.x";
  unsigned n = 44;
  shell_source_span_t names[] = {FIELD(44, 3), FIELD(47, 3)};
  shell_act_directory_t dir = {.names = names, .count = 2};
  shell_act_entry_t e = clean;
  e.directory = &dir;
  e.bank_size = strlen(s);
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  st_policy_t *p = shape("op *");
  sg_act_form_t f = {.shape = p, .destructive = true};
  sg_act_rule_t rule = {.check_globs = true, .forms = &f, .count = 1};
  sg_act_result_t r = sg_act_evaluate(s, n, &e, &rule);
  CHECK(r.finding == SG_ACT_UNMATCHED && r.pattern.start == n - 3);
  dir.count = 1;
  names[0].start = n - 3;
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_NO_MATCH);
  st_policy_free(p);
}

static void loop_items_follow_the_original_expansion(void) {
  const char *s = "f(){ for x; do set -- fixed; op \"$x\"; done; }; f *.x *.z"
                  "a.xb.x";
  unsigned n = 56;
  shell_source_span_t names[] = {FIELD(56, 3), FIELD(59, 3)};
  shell_act_directory_t dir = {.names = names, .count = 2};
  shell_act_entry_t e = clean;
  e.directory = &dir;
  e.bank_size = strlen(s);
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  st_policy_t *p = shape("op *");
  sg_act_form_t f = {.shape = p, .destructive = true};
  sg_act_rule_t rule = {.check_globs = true, .forms = &f, .count = 1};
  sg_act_result_t r = sg_act_evaluate(s, n, &e, &rule);
  CHECK(r.finding == SG_ACT_UNMATCHED && r.ordinal == 2 &&
        r.report.requests == 3);
  e.glob_options = SHELL_ACT_NULL;
  r = sg_act_evaluate(s, n, &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.report.requests == 2);
  st_policy_free(p);
}

static void loop_calls_may_rebind_the_current_item(void) {
  const char *s = "g(){ x=changed; }; f(){ for x; do op \"$x\"; g; op \"$x\"; "
                  "done; }; f *.x"
                  "a.xb.x";
  unsigned n = 69;
  shell_source_span_t names[] = {FIELD(69, 3), FIELD(72, 3)};
  shell_act_directory_t dir = {.names = names, .count = 2};
  shell_act_entry_t e = clean;
  e.directory = &dir;
  e.bank_size = strlen(s);
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, n, &e, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 4 && seen.globs[0] == 1 && !seen.globs[1] &&
        seen.globs[2] == 1 && !seen.globs[3] && seen.arg[2] == n + 3 &&
        seen.arg[1] == seen.arg[3]);
}

static void arity_comparison_uses_remaining_fields(void) {
  const char *s = "f(){ (( $# == 2 )) && op \"$@\"; shift; (( $# <= 1 )) && op "
                  "\"$1\"; }; f *.x"
                  "a.xb.x";
  unsigned n = 72;
  shell_source_span_t names[] = {FIELD(72, 3), FIELD(75, 3)};
  shell_act_directory_t dir = {.names = names, .count = 2};
  shell_act_entry_t e = clean;
  e.directory = &dir;
  e.bank_size = strlen(s);
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, n, &e, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 2 && seen.fields[0] == 2 && seen.fields[1] == 1 &&
        seen.arg[1] == n + 3);
  const char *bad = "f(){ (( $# == 01 )); }; f";
  CHECK(shell_act_analyze(bad, strlen(bad), &clean, observe, &seen, &report) ==
        SHELL_DEP_EUNMODELED);
}

static void failed_replacement_does_not_run_a_handler(void) {
  const char *s = "f(){ set -- *.z; op after; }; f || op recovery; op end"
                  "a.xb.x";
  unsigned n = 54;
  shell_source_span_t names[] = {FIELD(54, 3), FIELD(57, 3)};
  shell_act_directory_t dir = {.names = names, .count = 2};
  shell_act_entry_t e = clean;
  e.directory = &dir;
  e.bank_size = strlen(s);
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  seen_t seen = {0};
  shell_act_report_t report;
  e.glob_options = SHELL_ACT_FAIL;
  CHECK(shell_act_analyze(s, n, &e, observe, &seen, &report) == SHELL_DEP_OK &&
        report.aborted && report.status == 1 && report.glob_failed &&
        report.calls == 1 && !seen.count);
}

static void worker_failure_is_not_parent_expansion_failure(void) {
  const char *s = "f(){ op *.z; }; f & p=$!; op parent; wait \"$p\""
                  "a.xb.x";
  unsigned n = 46;
  shell_source_span_t names[] = {FIELD(46, 3), FIELD(49, 3)};
  shell_act_directory_t dir = {.names = names, .count = 2};
  shell_act_entry_t e = clean;
  e.directory = &dir;
  e.bank_size = strlen(s);
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  seen_t seen = {0};
  shell_act_report_t report;
  e.glob_options = SHELL_ACT_FAIL;
  e.fixed_jobs = true;
  CHECK(shell_act_analyze(s, n, &e, observe, &seen, &report) == SHELL_DEP_OK &&
        !report.glob_failed && report.worker_glob_failures == 1 &&
        !report.aborted && report.status == 1 && seen.count == 1 &&
        !seen.workers[0]);
}

static void deferred_action_checks_the_exiting_filename(void) {
  const char *s = "f(){ v=\"$1\"; }; v=safe; trap 'op \"$v\"' EXIT; f *.z"
                  "a.xb.x";
  unsigned n = 50;
  shell_source_span_t names[] = {FIELD(50, 3), FIELD(53, 3)};
  shell_act_directory_t dir = {.names = names, .count = 2};
  shell_act_entry_t e = clean;
  e.directory = &dir;
  e.bank_size = strlen(s);
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  st_policy_t *p = shape("op *");
  sg_act_form_t f = {.shape = p, .destructive = true};
  sg_act_rule_t rule = {.check_globs = true, .forms = &f, .count = 1};
  e.exit_actions = true;
  sg_act_result_t r = sg_act_evaluate(s, n, &e, &rule);
  CHECK(r.report.action_ran && r.finding == SG_ACT_UNMATCHED &&
        r.pattern.start == n - 3);
  dir.count = 1;
  names[0].start = n - 3;
  f.require_pattern = true;
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_NO_MATCH);
  st_policy_free(p);
}

static void source_inherits_the_exact_caller_trace(void) {
  const char *s = "f(){ . /i; }; f *.z"
                  "/i"
                  "op \"$@\"";
  unsigned n = (unsigned)(strstr(s, "/iop") - s);
  shell_act_file_t file = {
      .path = FIELD(n, 2), .body = FIELD(n + 2, 7), .object = 1, .version = 1};
  shell_act_directory_t dir = {0};
  shell_act_entry_t e = clean;
  e.files = &file;
  e.file_count = 1;
  e.directory = &dir;
  e.bank_size = strlen(s);
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  st_policy_t *p = shape("op *");
  sg_act_form_t f = {.shape = p, .destructive = true};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .check_globs = true};
  CHECK(sg_act_evaluate(s, n, &e, &rule).finding == SG_ACT_UNMATCHED);
  st_policy_free(p);
}

static void prefixed_entries_need_the_same_parent(void) {
  const char *s = "/a/x/a/y/b/z";
  shell_source_span_t names[] = {FIELD(0, 4), FIELD(4, 4)};
  shell_act_location_t place = {
      .prefix = FIELD(0, 3), .names = names, .count = 2};
  shell_act_directory_t dir = {.locations = &place, .location_count = 1};
  CHECK(act_directory_check(s, 12, &dir) == SHELL_DEP_OK);
  names[1] = FIELD(8, 4);
  CHECK(act_directory_check(s, 12, &dir) == SHELL_DEP_EUNMODELED);
  names[1] = FIELD(0, 4);
  CHECK(act_directory_check(s, 12, &dir) == SHELL_DEP_EUNMODELED);
  place.prefix.length = UINT32_MAX;
  CHECK(act_directory_check(s, 12, &dir) == SHELL_DEP_EUNMODELED);
}

static void missing_listing_is_not_an_empty_directory(void) {
  const char *s = "a/*b/*";
  shell_act_location_t places[] = {{.prefix = FIELD(0, 2)},
                                   {.prefix = FIELD(3, 2)}};
  shell_act_directory_t dir = {.locations = places, .location_count = 1}, out;
  unsigned skip;
  CHECK(act_locate(s, FIELD(0, 3), &dir, &out, &skip) == SHELL_DEP_OK &&
        skip == 2 && !out.count);
  CHECK(act_locate(s, FIELD(3, 3), &dir, &out, &skip) == SHELL_DEP_EUNMODELED);
  places[1].prefix = places[0].prefix;
  dir.location_count++;
  CHECK(act_locate(s, FIELD(0, 3), &dir, &out, &skip) == SHELL_DEP_EUNMODELED);
}

static void dot_filter_starts_after_the_directory(void) {
  const char *s = "a/*a/.xa/y";
  shell_source_span_t names[] = {FIELD(3, 4), FIELD(7, 3)};
  shell_act_location_t loc = {
      .prefix = FIELD(0, 2), .names = names, .count = 2};
  shell_act_directory_t dir = {.locations = &loc, .location_count = 1};
  act_values_t values;
  shell_act_glob_t event;
  CHECK(act_glob_word(s, FIELD(0, 3), &dir, 0, &values, &event) ==
            SHELL_DEP_OK &&
        values.count == 1 && values.fields[0].start == 7 &&
        values.fields[0].length == 3);
  CHECK(act_glob_word(s, FIELD(0, 3), &dir, SHELL_ACT_DOT, &values, &event) ==
            SHELL_DEP_OK &&
        values.count == 2 && values.fields[0].start == 3);
  loc.count = 0;
  CHECK(act_glob_word(s, FIELD(0, 3), &dir, 0, &values, &event) ==
            SHELL_DEP_OK &&
        event.action == SHELL_ACT_RETAINED && values.fields[0].length == 3);
}

static void rooted_globs_use_the_real_worker_arguments(void) {
  const char *s = "op /a/*.x & wait"
                  "/a/a.x/a/b.x";
  unsigned n = 16;
  shell_source_span_t names[] = {FIELD(n, 6), FIELD(n + 6, 6)};
  shell_act_location_t loc = {
      .prefix = FIELD(3, 3), .names = names, .count = 2};
  shell_act_directory_t dir = {.locations = &loc, .location_count = 1};
  shell_act_entry_t e = job_entry;
  e.directory = &dir;
  e.bank_size = strlen(s);
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  st_policy_t *p = shape("op /a/a.x /a/b.x");
  sg_act_form_t f = {
      .shape = p, .destructive = true, .writes_known = true, .write_fields = 3};
  sg_act_workspace_t owner = {.launch = FIELD(0, 9), .root = {"/a", 2}};
  sg_act_rule_t rule = {.forms = &f,
                        .count = 1,
                        .check_globs = true,
                        .workspace_outputs = true,
                        .workspaces = &owner,
                        .workspace_count = 1};
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_NO_MATCH);
  owner.root.data = "/b";
  CHECK(sg_act_evaluate(s, n, &e, &rule).finding == SG_ACT_WORKSPACE_ESCAPE);
  dir.location_count = 0;
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void list_snapshot_is_not_the_function_vector(void) {
  const char *s = "xABop";
  act_program_t p = {
      .source = s,
      .count = 2,
      .ops = {{.kind = ACT_LIST, .head = FIELD(0, 1), .count = 2, .end = 2},
              {.head = FIELD(3, 2), .words = 2, .count = 1}},
      .words = {{.bytes = FIELD(1, 1)},
                {.bytes = FIELD(2, 1)},
                {.role = ACT_NAMED, .bytes = FIELD(0, 1)}}};
  seen_t seen = {.status = {7, 19}};
  shell_act_report_t report;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 2 && seen.arg[0] == 1 && seen.arg[1] == 2 &&
        report.status == 19);
  p.ops[0].count = 0;
  seen = (seen_t){0};
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        !seen.count && !report.status);
}

static void break_levels_leave_the_correct_successor(void) {
  const char *s = "xABop";
  act_program_t p = {
      .source = s,
      .count = 2,
      .ops = {{.kind = ACT_LIST, .head = FIELD(0, 1), .count = 2, .end = 2},
              {.head = FIELD(3, 2), .words = 2, .count = 1}},
      .words = {{.bytes = FIELD(1, 1)},
                {.bytes = FIELD(2, 1)},
                {.role = ACT_NAMED, .bytes = FIELD(0, 1)}}};
  seen_t seen = {.status = {7, 19}};
  shell_act_report_t report;
  p.count = 5;
  p.ops[0].end = 5;
  p.ops[4] = p.ops[1];
  p.ops[1] = p.ops[0];
  p.ops[1].end = 4;
  p.ops[1].head = FIELD(3, 2);
  p.ops[2] = p.ops[4];
  p.ops[3] = (act_op_t){.kind = ACT_BREAK, .value = 2};
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 1 && !report.status);
  p.ops[3].value = 1;
  seen = (seen_t){0};
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 4);
}

static void outer_continue_skips_the_inner_and_outer_suffix(void) {
  const char *s = "xABop";
  act_program_t p = {
      .source = s,
      .count = 2,
      .ops = {{.kind = ACT_LIST, .head = FIELD(0, 1), .count = 2, .end = 2},
              {.head = FIELD(3, 2), .words = 2, .count = 1}},
      .words = {{.bytes = FIELD(1, 1)},
                {.bytes = FIELD(2, 1)},
                {.role = ACT_NAMED, .bytes = FIELD(0, 1)}}};
  seen_t seen = {.status = {7, 19}};
  shell_act_report_t report;
  p.count = 5;
  p.ops[0].end = 5;
  p.ops[4] = p.ops[1];
  p.ops[1] = p.ops[0];
  p.ops[1].end = 4;
  p.ops[1].head = FIELD(3, 2);
  p.ops[2] = p.ops[4];
  p.ops[3] = (act_op_t){.kind = ACT_CONTINUE, .value = 2};
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 2 && seen.arg[0] == 1 && seen.arg[1] == 2 &&
        !report.status);
  p.ops[3].value = 1;
  seen = (seen_t){0};
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 6);
}

static void explicit_list_bounds_are_independent(void) {
  const char *s = " A 'B C' '' \"$@\"";
  act_program_t p = {.source = s};
  act_op_t op = {0};
  CHECK(act_list_words(&p, 0, strlen(s), true, &op) == SHELL_DEP_OK &&
        op.count == 4 && p.used == 4 && p.words[1].bytes.length == 3 &&
        !p.words[2].bytes.length && p.words[3].role == ACT_VECTOR);
  CHECK(act_list_words(&p, 0, strlen(s), false, &op) == SHELL_DEP_EUNMODELED &&
        p.used == 4);
  p.used = ACT_WORDS - 1;
  CHECK(act_list_words(&p, 0, strlen(s), true, &op) == SHELL_DEP_ETRUNC &&
        p.used == ACT_WORDS - 1);
}

static void for_list_admission_requires_the_profile(void) {
  const char *s = "for x in A \"B C\" \"\"; do op \"$x\"; done";
  shell_act_entry_t e = clean;
  e.extended_loops = true;
  seen_t seen = {.status = {0, 1, 17}};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 3 && report.status == 17 && s[seen.arg[0]] == 'A' &&
        !memcmp(s + seen.arg[1], "B C", 3));
  CHECK(shell_act_analyze(s, strlen(s), &clean, observe, &seen, &report) ==
        SHELL_DEP_EUNMODELED);
  s = "false; for x in; do op unreachable; done";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        !seen.count && !report.status);
}

static void sourced_list_snapshots_actual_arguments(void) {
  const char *s = "v=A; . /i B C; op \"$v\""
                  "/i"
                  "for v in \"$v\" \"$@\"; do op \"$v\"; done";
  unsigned n = 22;
  shell_act_file_t file = {FIELD(n, 2), FIELD(n + 2, 36), 23, 42};
  shell_act_entry_t entry = clean;
  entry.files = &file;
  entry.file_count = 1;
  entry.bank_size = strlen(s);
  entry.extended_loops = true;
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, n, &entry, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 4 && s[seen.arg[0]] == 'A' && s[seen.arg[1]] == 'B' &&
        s[seen.arg[2]] == 'C' && seen.arg[3] == seen.arg[2]);
}

static void nested_for_reads_outer_before_rebinding(void) {
  const char *s =
      "for x in A B; do for x in \"$x\" C; do op \"$x\"; done; op \"$x\"; done";
  shell_act_entry_t e = clean;
  e.extended_loops = true;
  seen_t seen = {.status = {0}};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 6 && s[seen.arg[0]] == 'A' && s[seen.arg[3]] == 'B' &&
        s[seen.arg[2]] == 'C' && seen.arg[1] == seen.arg[5]);
}

static void for_globs_transfer_individual_origins(void) {
  const char *s = "for x in *.x fixed *.z; do op \"$x\"; done"
                  "a.xb.x";
  unsigned n = 40;
  shell_source_span_t names[] = {FIELD(40, 3), FIELD(43, 3)};
  shell_act_directory_t dir = {.names = names, .count = 2};
  shell_act_entry_t e = clean;
  e.directory = &dir;
  e.bank_size = strlen(s);
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  seen_t seen = {0};
  shell_act_report_t report;
  e.extended_loops = true;
  e.glob_options = SHELL_ACT_NULL;
  CHECK(shell_act_analyze(s, n, &e, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 3 && seen.globs[0] == 1 && seen.globs[1] == 1 &&
        !seen.globs[2] && seen.arg[0] == n);
  e.glob_options = SHELL_ACT_FAIL;
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, n, &e, observe, &seen, &report) == SHELL_DEP_OK &&
        report.glob_failed && !seen.count);
}

static void transfer_is_confined_to_its_lexical_owner(void) {
  const char *s =
      "for x in A B C; do op \"$x\" || continue; next; break; after; done; end";
  shell_act_entry_t e = clean;
  e.extended_loops = true;
  seen_t seen = {.status = {5, 0, 1, 9}};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 4 && s[seen.arg[0]] == 'A' && s[seen.arg[1]] == 'B' &&
        report.status == 9);
  const char *bad = "f(){ break; }; for x in A; do f; done";
  CHECK(shell_act_analyze(bad, strlen(bad), &e, observe, &seen, &report) ==
        SHELL_DEP_EUNMODELED);
}

static void counted_break_and_continue_clamp_without_wrap(void) {
  const char *s = "for x in A B; do for y in C D; do op \"$x\"; continue 9; "
                  "done; lost; done; end";
  shell_act_entry_t e = clean;
  e.extended_loops = true;
  seen_t seen = {.status = {0}};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 3 && s[seen.arg[1]] == 'B' && !report.status);
  s = "for x in A B; do for y in C D; do op \"$x\"; break 2; done; lost; done";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 1 && !report.status);
  s = "for x in A B; do break 0; done";
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
        SHELL_DEP_EUNMODELED);
}

static void transfer_depth_comes_from_live_binding(void) {
  const char *s = "for x in 1 2; do for y in C D; do op \"$x\"; break \"$x\"; "
                  "done; next; done; end";
  shell_act_entry_t e = clean;
  e.extended_loops = true;
  seen_t seen = {.status = {0}};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 4 && s[seen.arg[0]] == '1' && s[seen.arg[2]] == '2');
  s = "for x in 0; do continue \"$x\"; done";
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
        SHELL_DEP_EUNMODELED);
}

static void while_false_does_not_replace_body_status(void) {
  act_program_t p = {.source = "abcdef",
                     .count = 3,
                     .ops = {{.kind = ACT_WHILE, .then_start = 2, .end = 3},
                             {.head = FIELD(0, 1)},
                             {.head = FIELD(1, 1)}}};
  seen_t seen = {.status = {0, 7, 0, 39, 1}};
  shell_act_report_t report;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 5 && report.status == 39 && seen.tested[0] &&
        !seen.tested[1]);
  p.errexit = true;
  seen = (seen_t){.status = {5}};
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        !report.aborted && seen.count == 1 && !report.status);
  seen = (seen_t){.status = {0, 9}};
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        report.aborted && report.status == 9);
}

static void until_retains_non_boolean_guard_status(void) {
  act_program_t p = {.source = "abc",
                     .count = 3,
                     .ops = {{.kind = ACT_UNTIL, .then_start = 2, .end = 3},
                             {.head = FIELD(0, 1)},
                             {.head = FIELD(1, 1)}}};
  seen_t seen = {.status = {127, 31, 9, 83, 0}};
  shell_act_report_t report;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        report.status == 83 && seen.count == 5 && seen.tested[2]);
  p.ops[2].kind = ACT_TERMINATE_LAST;
  seen = (seen_t){.status = {93}};
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        report.status == 93 && report.explicit_exit);
}

static void guarded_transfer_uses_one_back_edge(void) {
  act_program_t p = {.source = "a",
                     .count = 3,
                     .ops = {{.kind = ACT_WHILE, .then_start = 2, .end = 3},
                             {.head = FIELD(0, 1)},
                             {.kind = ACT_CONTINUE, .value = 1}}};
  seen_t seen = {.status = {0, 0, 9}};
  shell_act_report_t report;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 3 && !report.status);
  p.ops[2].kind = ACT_BREAK;
  seen = (seen_t){0};
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 1 && !report.status);
  p.ops[2].value = 2;
  seen = (seen_t){0};
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_EUNMODELED);
}

static void loops_guard_shift_and_recheck_current_arguments(void) {
  const char *s = "f(){ while (( $# )); do op \"$1\"; shift; done; }; f A B C";
  shell_act_entry_t e = clean;
  e.extended_loops = true;
  seen_t seen = {.status = {0}};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 3 && s[seen.arg[2]] == 'C' && !report.status);
  s = "until probe; do op; done";
  seen = (seen_t){.status = {9, 27, 0}};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 3 && report.status == 27);
  s = "while true; do continue; done";
  report.status = 123;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_ETRUNC &&
        report.status == 123);
  CHECK(shell_act_analyze(s, strlen(s), &clean, observe, &seen, &report) ==
        SHELL_DEP_EUNMODELED);
}

static void source_loop_returns_last_guard_byte(void) {
  const char *s = "f(){ . /i A B; op \"$1\"; }; f root"
                  "/i"
                  "while (( $# )); do op \"$1\"; shift; done; return 7";
  unsigned n = 33;
  shell_act_file_t file = {FIELD(n, 2), FIELD(n + 2, 49), 23, 42};
  shell_act_entry_t entry = clean;
  entry.files = &file;
  entry.file_count = 1;
  entry.bank_size = strlen(s);
  entry.extended_loops = true;
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, n, &entry, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 3 && s[seen.arg[0]] == 'A' && s[seen.arg[1]] == 'B' &&
        s[seen.arg[2]] == 'r');
  const char *r = ". /i"
                  "/i"
                  "until probe; do return; done";
  file.path.start = 4;
  file.body = FIELD(6, strlen(r) - 6);
  entry.bank_size = strlen(r);
  seen = (seen_t){.status = {19}};
  CHECK(shell_act_analyze(r, 4, &entry, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        report.status == 19);
}

static void predicate_arity_matters_after_expansion(void) {
  const char *s = "-n-z!A";
  shell_source_span_t v[] = {FIELD(0, 2), FIELD(5, 0)};
  unsigned char raw;
  CHECK(act_predicate(s, v, 0, &raw) == SHELL_DEP_OK && raw == 1);
  CHECK(act_predicate(s, v, 1, &raw) == SHELL_DEP_OK && !raw);
  CHECK(act_predicate(s, v, 2, &raw) == SHELL_DEP_OK && raw == 1);
  v[0] = FIELD(2, 2);
  CHECK(act_predicate(s, v, 2, &raw) == SHELL_DEP_OK && !raw);
  v[0] = FIELD(4, 1);
  v[1].length = 1;
  CHECK(act_predicate(s, v, 2, &raw) == SHELL_DEP_OK && raw == 1);
}

static void binary_test_is_not_pattern_matching(void) {
  const char *s = "A==*!=A";
  shell_source_span_t v[] = {FIELD(0, 1), FIELD(1, 2), FIELD(3, 1)};
  unsigned char raw;
  CHECK(act_predicate(s, v, 3, &raw) == SHELL_DEP_OK && raw == 1);
  v[1] = FIELD(4, 2);
  CHECK(act_predicate(s, v, 3, &raw) == SHELL_DEP_OK && !raw);
  v[2] = FIELD(6, 1);
  CHECK(act_predicate(s, v, 3, &raw) == SHELL_DEP_OK && raw == 1);
  v[1] = FIELD(1, 1);
  CHECK(act_predicate(s, v, 3, &raw) == SHELL_DEP_OK && !raw);
}

static void numeric_test_error_is_neither_false_nor_true(void) {
  const char *s = "-2-gt-10bad";
  shell_source_span_t v[] = {FIELD(0, 2), FIELD(2, 3), FIELD(5, 3)};
  unsigned char raw;
  CHECK(act_predicate(s, v, 3, &raw) == SHELL_DEP_OK && !raw);
  v[2] = FIELD(8, 3);
  CHECK(act_predicate(s, v, 3, &raw) == SHELL_DEP_OK && raw == 2);
  v[1] = FIELD(0, 2);
  CHECK(act_predicate(s, v, 3, &raw) == SHELL_DEP_EUNMODELED);
}

static void guard_values_are_decoded_at_each_iteration(void) {
  const char *s = "xABop";
  act_program_t p = {
      .source = s,
      .count = 2,
      .ops = {{.kind = ACT_LIST, .head = FIELD(0, 1), .count = 2, .end = 2},
              {.head = FIELD(3, 2), .words = 2, .count = 1}},
      .words = {{.bytes = FIELD(1, 1)},
                {.bytes = FIELD(2, 1)},
                {.role = ACT_NAMED, .bytes = FIELD(0, 1)}}};
  seen_t seen = {.status = {7, 19}};
  shell_act_report_t report;
  p.count = p.ops[0].end = 3;
  p.ops[2] = p.ops[1];
  p.ops[2].incoming = ACT_AND;
  p.source = "xABop=";
  p.ops[1] = (act_op_t){.kind = ACT_TEST, .words = 2, .count = 3};
  p.words[3].bytes = FIELD(5, 1);
  p.words[4].bytes = FIELD(2, 1);
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 1 && seen.arg[0] == 2 && report.status == 7);
}

static void predicate_filter_selects_a_specific_transfer(void) {
  const char *s = "for x in skip A stop B; do test \"$x\" = skip && continue; "
                  "test \"$x\" = stop && break; op \"$x\"; done";
  shell_act_entry_t e = clean;
  e.extended_loops = true;
  seen_t seen = {.status = {0}};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 1 && s[seen.arg[0]] == 'A' && !report.status);
  s = "test bad -gt 3";
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        report.status == 2);
  s = "! test bad -gt 3";
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        !report.status);
}

static void bracket_filter_excludes_its_closing_word(void) {
  const char *s = "for x in a b; do [ \"$x\" != a ] && op \"$x\"; done";
  shell_act_entry_t e = clean;
  e.extended_loops = true;
  seen_t seen = {.status = {0}};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 1 && s[seen.arg[0]] == 'b' && !report.status);
  s = "[ x";
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
        SHELL_DEP_EUNMODELED);
  s = "[ ]";
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        report.status == 1);
}

static void test_negation_keeps_argument_error(void) {
  const char *s = "test ! bad -eq 1";
  shell_act_entry_t e = clean;
  e.extended_loops = true;
  seen_t seen = {.status = {0}};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        !seen.count && report.status == 2);
  s = "[ ! -n '' ]";
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        !report.status);
  s = "test ! = '!'";
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        !report.status);
}

static void signed_status_uses_low_byte_and_rejects_overflow(void) {
  const char *s = "-1+25818446744073709551616";
  unsigned char byte;
  CHECK(act_status_operand(s, FIELD(0, 2), &byte) == SHELL_DEP_OK &&
        byte == 255);
  CHECK(act_status_operand(s, FIELD(2, 4), &byte) == SHELL_DEP_OK && byte == 2);
  CHECK(act_status_operand(s, FIELD(6, 20), &byte) == SHELL_DEP_EUNMODELED &&
        byte == 2);
  CHECK(act_status_operand(s, FIELD(0, 1), &byte) == SHELL_DEP_EUNMODELED);
}

static void return_value_comes_from_the_selected_iteration(void) {
  const char *s = "f(){ for x in \"$@\"; do test \"$x\" = 0 && continue; "
                  "return \"$x\"; done; }; f 0 -7 2";
  shell_act_entry_t e = clean;
  e.extended_loops = true;
  seen_t seen = {.status = {0}};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        !seen.count && report.status == 249 && !report.aborted);
  s = "f(){ return 1027; }; f";
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        report.status == 3);
  s = "f(){ return \"$1\"; }; f bad";
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
        SHELL_DEP_EUNMODELED);
}

static void dynamic_exit_is_not_ordinary_loop_completion(void) {
  const char *s = "f(){ local v=A; trap 'op \"$v\"' EXIT; for x in \"$@\"; do "
                  "exit \"$x\"; done; }; f 511; op missed";
  shell_act_entry_t e = clean;
  e.extended_loops = true;
  seen_t seen = {.status = {7}};
  shell_act_report_t report;
  e.exit_actions = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        report.explicit_exit && report.status == 255 &&
        report.before_action == 255 && seen.count == 1 &&
        s[seen.arg[0]] == 'A');
}

static void shift_uses_full_runtime_count(void) {
  const char *s = "f(){ for n in 256 0 2; do shift \"$n\" || op failed; op "
                  "\"$1\"; done; }; f A B C";
  shell_act_entry_t e = clean;
  e.extended_loops = true;
  seen_t seen = {.status = {0}};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 4 && s[seen.arg[1]] == 'A' &&
        seen.arg[1] == seen.arg[2] && s[seen.arg[3]] == 'C');
  s = "f(){ shift \"$1\"; }; f oops";
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
        SHELL_DEP_EUNMODELED);
}

static void empty_and_skipped_loops_are_distinct(void) {
  const char *s = "for x in A B; do for y in; do op; done; continue; done; "
                  "false && while true; do op; done; until true; do op; done";
  shell_act_entry_t e = clean;
  e.extended_loops = true;
  seen_t seen = {.status = {0}};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        report.loops == 4 && report.iterations == 2 && !seen.count &&
        !report.status);
}

static void item_identity_outlives_iterator_rebinding(void) {
  const char *s =
      "g(){ op \"$x\"; }; for x in A B; do x=other; g; done; op end";
  shell_act_entry_t e = clean;
  e.extended_loops = true;
  seen_t seen = {.status = {0}};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 3 && seen.pass[0] == 1 && seen.pass[1] == 2 &&
        !seen.pass[2] && s[seen.item[1]] == 'B' && s[seen.arg[1]] == 'o');
}

static void guard_visits_are_not_phantom_iterations(void) {
  const char *s = "for x in A B; do while probe; do op; done; done";
  shell_act_entry_t e = clean;
  e.extended_loops = true;
  seen_t seen = {.status = {0, 0, 1, 1}};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        report.loops == 3 && report.iterations == 3 &&
        report.guard_visits == 3 && seen.count == 4 && seen.guard[0] &&
        !seen.guard[1] && seen.guard[2] && seen.pass[2] == 2 &&
        seen.parent[2] == 1 && seen.parent[3] == 3);
}

static void per_pass_attempt_caps_reset_between_items(void) {
  const char *s = "for x in A B; do op \"$x\"; op \"$x\"; done";
  shell_act_entry_t e = clean;
  e.extended_loops = true;
  st_policy_t *p = shape("op *");
  sg_act_form_t f = {.shape = p, .key = 1, .pass_event = true};
  sg_act_pass_t scope = {
      .site = FIELD(0, strlen(s)), .bounded = true, .maximum = 1};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .pass = &scope};
  sg_act_result_t r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PASS_LIMIT && r.ordinal == 1 && r.pass_id == 1);
  scope.maximum = 2;
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.peak_events == 2 &&
        r.report.requests == 4);
  st_policy_free(p);
}

static void empty_pass_cannot_borrow_a_sibling_event(void) {
  const char *s =
      "for x in A B; do test \"$x\" = B && continue; op \"$x\"; done";
  shell_act_entry_t e = clean;
  e.extended_loops = true;
  st_policy_t *p = shape("op *");
  sg_act_form_t f = {.shape = p, .key = 1, .pass_event = true};
  sg_act_pass_t scope = {.site = FIELD(0, strlen(s)), .minimum = 1};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .pass = &scope};
  sg_act_result_t r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PASS_MISSING && r.pass_id == 2 &&
        r.report.requests == 1);
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH && paths.witness.pass_id == 2);
  st_policy_free(p);
}

static void selected_key_must_match_the_entry_item(void) {
  const char *s = "for x in A B; do x=A; op \"$x\"; done";
  shell_act_entry_t e = clean;
  e.extended_loops = true;
  st_policy_t *p = shape("op *");
  sg_act_form_t f = {.shape = p, .key = 1, .pass_event = true};
  sg_act_pass_t scope = {.site = FIELD(0, strlen(s)), .same_item = true};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .pass = &scope};
  sg_act_result_t r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.finding == SG_ACT_PASS_KEY &&
        r.pass_id == 2 && r.ordinal == 1);
  f.key = 0;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void nested_events_can_be_scoped_to_the_outer_item(void) {
  const char *s = "for x in A B; do for y in C D; do op \"$x\"; done; done";
  shell_act_entry_t e = clean;
  e.extended_loops = true;
  st_policy_t *p = shape("op *");
  sg_act_form_t f = {.shape = p, .key = 1, .pass_event = true};
  sg_act_pass_t scope = {
      .site = FIELD(0, strlen(s)), .minimum = 2, .same_item = true};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .pass = &scope};
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding ==
        SG_ACT_PASS_MISSING);
  scope.descendants = true;
  sg_act_result_t r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.peak_events == 2 &&
        r.report.iterations == 6);
  st_policy_free(p);
}

static void pass_success_and_attempts_are_independent(void) {
  const char *s = "for x in A B; do op \"$x\"; done";
  shell_act_entry_t e = clean;
  e.extended_loops = true;
  st_policy_t *p = shape("op *");
  sg_act_form_t f = {.shape = p, .key = 1, .pass_event = true};
  sg_act_pass_t scope = {.site = FIELD(0, strlen(s)),
                         .minimum = 1,
                         .success_minimum = true,
                         .bounded = true,
                         .maximum = 1};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .pass = &scope};
  f.alternative = true;
  f.other = 7;
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_PASS_MISSING);
  scope.success_minimum = false;
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.routes == 4);
  scope.maximum = 0;
  f.alternative = false;
  f.raw = 9;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding == SG_ACT_PASS_LIMIT);
  st_policy_free(p);
}

static void wrapped_events_use_their_own_key_and_raw_result(void) {
  st_policy_t *parent = shape("wrap * *"), *inner = shape("tool *");
  shell_act_candidate_t table[] = {{"/a/wrap", 7, 11}, {"/b/tool", 7, 22}};
  shell_act_search_t outer = {
      .candidates = table, .count = 2, .path = "/a", .length = 2};
  shell_act_search_t nested = outer;
  nested.path = "/b";
  shell_act_entry_t e = clean;
  e.search = &outer;
  sg_act_access_t empty = {0};
  sg_act_form_t child = {.shape = inner,
                         .executable = 22,
                         .access = &empty,
                         .writes_known = true,
                         .write_fields = 1};
  sg_act_helper_t spec = {
      .field = 1, .forms = &child, .count = 1, .search = &nested};
  sg_act_form_t f = {.shape = parent,
                     .helper = &spec,
                     .raw = 6,
                     .access = &empty,
                     .writes_known = true};
  sg_act_rule_t rule = {.forms = &f, .count = 1};
  sg_act_pair_t pair = {11, 22};
  rule.check_helpers = true;
  rule.pairs = &pair;
  rule.pair_count = 1;
  const char *s = "for x in A B; do wrap tool \"$x\"; done";
  e.extended_loops = true;
  sg_act_pass_t scope = {.site = FIELD(0, strlen(s)),
                         .same_item = true,
                         .minimum = 1,
                         .success_minimum = true};
  rule.pass = &scope;
  child.key = 1;
  child.pass_event = true;
  sg_act_result_t r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.peak_events == 1 &&
        r.report.status == 6);
  e.indexed_arrays = true;
  s = "A[2]=X; for x in \"${A[@]}\"; do wrap tool \"$x\"; done";
  scope.site = FIELD(8, strlen(s) - 8);
  scope.current_cell = true;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  child.raw = 7;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding ==
        SG_ACT_PASS_MISSING);
  child.alternative = true;
  child.other = 0;
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).status == SG_EFFECT_UNKNOWN);
  st_policy_free(parent);
  st_policy_free(inner);
}

static void zero_pass_is_not_proof_of_participation(void) {
  const char *s = "for x in; do op unused; done";
  shell_act_entry_t e = clean;
  e.extended_loops = true;
  st_policy_t *p = shape("op *");
  sg_act_form_t f = {.shape = p, .key = 1, .pass_event = true};
  sg_act_pass_t scope = {
      .site = FIELD(0, strlen(s)), .minimum = 1, .require_entry = true};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .pass = &scope};
  sg_act_result_t r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PASS_ABSENT && !r.report.iterations &&
        !r.report.requests);
  scope.require_entry = false;
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).complete);
  st_policy_free(p);
}

static void extra_event_after_the_list_is_not_owned(void) {
  const char *s = "for x in A; do op A; done; op B";
  shell_act_entry_t e = clean;
  e.extended_loops = true;
  st_policy_t *p = shape("op *");
  sg_act_form_t f = {.shape = p, .key = 1, .pass_event = true};
  sg_act_pass_t scope = {.site = FIELD(0, strlen(s)), .exclusive = true};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .pass = &scope};
  scope.site.length = (unsigned)(strstr(s, "; op B") - s);
  sg_act_result_t r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PASS_OUTSIDE && r.ordinal == 1);
  s = "while op A; do break; done";
  scope.site.length = strlen(s);
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding ==
        SG_ACT_PASS_OUTSIDE);
  scope.exclusive = false;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  st_policy_free(p);
}

static void preparation_cannot_cross_the_back_edge(void) {
  const char *s = "for x in A B; do test \"$x\" = A && prepare K; use K; done";
  shell_act_entry_t e = clean;
  e.extended_loops = true;
  st_policy_t *a = shape("prepare *"), *b = shape("use *");
  sg_act_form_t forms[] = {{.shape = a, .role = SG_ACT_PREPARE, .key = 1},
                           {.shape = b, .role = SG_ACT_USE, .key = 1}};
  sg_act_pass_t pass = {.site = FIELD(0, strlen(s))};
  sg_act_rule_t rule = {.forms = forms,
                        .count = 2,
                        .pass = &pass,
                        .prepared = true,
                        .same_prepared_key = true};
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  pass.fresh_prepare = true;
  sg_act_result_t r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_UNPREPARED && r.ordinal == 2);
  st_policy_free(a);
  st_policy_free(b);
}

static void a_matching_key_cannot_pop_an_outer_frame(void) {
  const char *s = "for x in A B; do if test \"$x\" = A; then save K; else "
                  "restore K; fi; done";
  shell_act_entry_t e = clean;
  e.extended_loops = true;
  st_policy_t *push = shape("save *"), *pop = shape("restore *");
  sg_act_form_t forms[] = {{.shape = push, .role = SG_ACT_SAVE, .key = 1},
                           {.shape = pop, .role = SG_ACT_RESTORE, .key = 1}};
  sg_act_pass_t scope = {.site = FIELD(0, strstr(s, "done") - s + 4),
                         .isolate_stack = true};
  sg_act_rule_t rule = {
      .forms = forms, .count = 2, .lifo = true, .pass = &scope};
  sg_act_result_t r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PASS_STACK && r.pass_id == 2);
  scope.isolate_stack = false;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  st_policy_free(push);
  st_policy_free(pop);
}

static void body_balance_cannot_be_repaired_after_break(void) {
  const char *s = "for x in A; do save K; break; done; restore K";
  shell_act_entry_t e = clean;
  e.extended_loops = true;
  st_policy_t *push = shape("save *"), *pop = shape("restore *");
  sg_act_form_t forms[] = {{.shape = push, .role = SG_ACT_SAVE, .key = 1},
                           {.shape = pop, .role = SG_ACT_RESTORE, .key = 1}};
  sg_act_pass_t scope = {.site = FIELD(0, strstr(s, "done") - s + 4),
                         .balance_body = true};
  sg_act_rule_t rule = {
      .forms = forms, .count = 2, .lifo = true, .pass = &scope};
  sg_act_result_t r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PASS_BALANCE && r.pass_id == 1);
  scope.balance_body = false;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  st_policy_free(push);
  st_policy_free(pop);
}

static void failed_attempts_still_count_on_each_route(void) {
  const char *s = "for x in A B A; do submit \"$x\"; done";
  shell_act_entry_t e = clean;
  e.extended_loops = true;
  st_policy_t *p = shape("submit *");
  sg_act_attempt_t contract = {.family = 1, .field = 1};
  sg_act_form_t f = {.shape = p, .attempt = &contract, .raw = 17};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .check_attempts = true};
  sg_act_result_t r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.finding == SG_ACT_RETRY &&
        r.ordinal == 2 && !r.other_ordinal && r.attempts == 3 &&
        r.distinct_attempts == 2);
  s = "submit A || submit A";
  f.alternative = true;
  f.other = 0;
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).status == SG_EFFECT_MATCH);
  s = "submit A && submit B || submit C";
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).complete);
  st_policy_free(p);
}

static void retry_tokens_must_be_stable_and_nonempty(void) {
  const char *s = "for x in A A; do submit \"$x\" ticket; done";
  shell_act_entry_t e = clean;
  e.extended_loops = true;
  st_policy_t *p = shape("submit * *");
  sg_act_attempt_t contract = {.family = 1, .field = 1};
  sg_act_form_t f = {.shape = p, .attempt = &contract, .raw = 17};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .check_attempts = true};
  contract.domain = 9;
  contract.token = 2;
  sg_act_result_t r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.attempts == 2 &&
        r.distinct_attempts == 1);
  s = "submit A one; submit A two";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding == SG_ACT_RETRY);
  s = "submit A ''";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void idempotent_forms_cannot_protect_an_unrelated_retry(void) {
  const char *s = "submit A; submit A";
  shell_act_entry_t e = clean;
  e.extended_loops = true;
  st_policy_t *p = shape("submit *");
  sg_act_attempt_t contract = {.family = 1, .field = 1};
  sg_act_form_t f = {.shape = p, .attempt = &contract, .raw = 17};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .check_attempts = true};
  contract.idempotent = true;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  st_policy_t *q = shape("publish *");
  sg_act_attempt_t other = {.family = 1, .field = 1};
  sg_act_form_t forms[] = {f, {.shape = q, .attempt = &other}};
  rule.forms = forms;
  rule.count = 2;
  s = "submit A; publish A";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding == SG_ACT_RETRY);
  other.family = 2;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  st_policy_free(p);
  st_policy_free(q);
}

static void helper_retry_joins_the_direct_key_history(void) {
  st_policy_t *parent = shape("wrap * *"), *inner = shape("tool *");
  shell_act_candidate_t table[] = {{"/a/wrap", 7, 11}, {"/b/tool", 7, 22}};
  shell_act_search_t outer = {
      .candidates = table, .count = 2, .path = "/a", .length = 2};
  shell_act_search_t nested = outer;
  nested.path = "/b";
  shell_act_entry_t e = clean;
  e.search = &outer;
  sg_act_access_t empty = {0};
  sg_act_form_t child = {.shape = inner,
                         .executable = 22,
                         .access = &empty,
                         .writes_known = true,
                         .write_fields = 1};
  sg_act_helper_t spec = {
      .field = 1, .forms = &child, .count = 1, .search = &nested};
  sg_act_form_t f = {.shape = parent,
                     .helper = &spec,
                     .raw = 6,
                     .access = &empty,
                     .writes_known = true};
  sg_act_rule_t rule = {.forms = &f, .count = 1};
  sg_act_pair_t pair = {11, 22};
  rule.check_helpers = true;
  rule.pairs = &pair;
  rule.pair_count = 1;
  sg_act_attempt_t contract = {.family = 7, .field = 1};
  child.attempt = &contract;
  rule.check_attempts = true;
  sg_act_form_t forms[] = {f, child};
  rule.forms = forms;
  rule.count = 2;
  outer.path = "/a:/b";
  outer.length = 5;
  shell_act_candidate_t entries[] = {
      {"/a/tool", 7, 0}, {"/a/wrap", 7, 11}, {"/b/tool", 7, 22}};
  outer.candidates = entries;
  outer.count = 3;
  const char *s = "tool X; wrap tool X";
  sg_act_result_t r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_RETRY && r.helper == 22 && r.ordinal == 1 &&
        !r.other_ordinal);
  s = "wrap tool X; tool Y";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  st_policy_free(parent);
  st_policy_free(inner);
}

static void distinct_effect_budget_is_path_local(void) {
  const char *s = "for x in A A B; do submit \"$x\"; done";
  shell_act_entry_t e = clean;
  e.extended_loops = true;
  st_policy_t *p = shape("submit *");
  sg_act_attempt_t contract = {.family = 1, .field = 1};
  sg_act_form_t f = {.shape = p, .attempt = &contract, .raw = 17};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .check_attempts = true};
  contract.idempotent = true;
  rule.bound_distinct = true;
  rule.distinct_limit = 2;
  sg_act_result_t r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.attempts == 3 &&
        r.distinct_attempts == 2);
  rule.distinct_limit = 1;
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DISTINCT_LIMIT && r.ordinal == 2);
  st_policy_t *q = shape("probe");
  sg_act_form_t forms[] = {f, {.shape = q, .alternative = true, .other = 1}};
  rule.forms = forms;
  rule.count = 2;
  s = "if probe; then submit A; else submit B; fi";
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.routes == 2);
  st_policy_free(q);
  st_policy_free(p);
}

static void case_subject_is_stable_across_reassignment(void) {
  const char *s = "xAB";
  act_jobs_t jobs = {0};
  act_binding_t b = {.name = FIELD(0, 1), .value = FIELD(1, 1)};
  CHECK(act_store(&jobs, s, b) == SHELL_DEP_OK);
  act_word_t word = {.role = ACT_NAMED, .bytes = FIELD(0, 1)};
  act_subject_t value;
  CHECK(act_subject(s, &jobs, &word, (shell_act_args_t){0}, &value) ==
        SHELL_DEP_OK);
  b.value = FIELD(2, 1);
  CHECK(act_store(&jobs, s, b) == SHELL_DEP_OK && value.length == 1 &&
        *value.bytes == 'A');
  word.role = ACT_INDEX;
  word.index = 1;
  CHECK(act_subject(s, &jobs, &word, (shell_act_args_t){0}, &value) ==
        SHELL_DEP_EUNMODELED);
  CHECK(act_subject(s, &jobs, &word, (shell_act_args_t){&b.value, 1}, &value) ==
            SHELL_DEP_OK &&
        *value.bytes == 'B');
}

static void all_status_selectors_keep_their_full_byte(void) {
  for (unsigned j = 0; j < 256; ++j) {
    char digits[4];
    int n = snprintf(digits, sizeof digits, "%u", j);
    act_subject_t v;
    act_status_subject((unsigned char)j, &v);
    CHECK(n > 0 && v.length == (size_t)n && !memcmp(v.bytes, digits, v.length));
  }
}

static void case_alternatives_preserve_quoted_literals(void) {
  act_subject_t v = {.bytes = "urgent", .length = 6};
  bool hit;
  CHECK(act_clause("hold|ur*)", FIELD(0, 9), &v, &hit) == SHELL_DEP_OK && hit);
  CHECK(act_clause("'ur*')", FIELD(0, 6), &v, &hit) == SHELL_DEP_OK && !hit);
  CHECK(act_clause("a|b)", FIELD(0, 4), &v, &hit) == SHELL_DEP_OK && !hit);
  v.bytes = "";
  v.length = 0;
  CHECK(act_clause("'')", FIELD(0, 3), &v, &hit) == SHELL_DEP_OK && hit);
}

static void case_first_match_skips_nested_headers(void) {
  act_program_t p = {.source = "A)B)*)",
                     .count = 6,
                     .ops = {{.kind = ACT_CASE, .end = 6},
                             {.kind = ACT_ARM, .head = FIELD(0, 2), .end = 4},
                             {.kind = ACT_ARM, .head = FIELD(4, 2), .end = 3},
                             {.kind = ACT_FIXED},
                             {.kind = ACT_ARM, .head = FIELD(2, 2), .end = 5},
                             {.kind = ACT_ARM, .head = FIELD(4, 2), .end = 6}}};
  act_subject_t v = {.bytes = "B", .length = 1};
  unsigned found;
  CHECK(act_next_arm(&p, 1, 6, &v, &found) == SHELL_DEP_OK && found == 4);
  v.bytes = "C";
  CHECK(act_next_arm(&p, 1, 5, &v, &found) == SHELL_DEP_OK && found == 5);
  CHECK(act_next_arm(&p, 1, 6, &v, &found) == SHELL_DEP_OK && found == 5);
}

static void typed_case_has_one_selected_body(void) {
  act_program_t p = {.source = "ABA)B)xy",
                     .count = 5,
                     .ops = {{.kind = ACT_CASE, .end = 5},
                             {.kind = ACT_ARM, .head = FIELD(2, 2), .end = 3},
                             {.head = FIELD(6, 1)},
                             {.kind = ACT_ARM, .head = FIELD(4, 2), .end = 5},
                             {.head = FIELD(7, 1)}},
                     .words = {{.bytes = FIELD(0, 1)}}};
  seen_t seen = {.status = {27, 63}};
  shell_act_report_t report;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        report.status == 27 && seen.count == 1 && seen.head[0] == 6);
  p.words[0].bytes = FIELD(1, 1);
  seen = (seen_t){.status = {17}};
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        report.status == 17 && seen.head[0] == 7);
  p.words[0].bytes = FIELD(6, 1);
  seen = (seen_t){0};
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        !report.status && !seen.count);
}

static void status_dispatch_sees_negation_after_raw_result(void) {
  act_program_t p = {
      .source = "x17)y0)z",
      .count = 6,
      .ops = {{.head = FIELD(0, 1)},
              {.kind = ACT_CASE, .end = 6, .status_subject = true},
              {.kind = ACT_ARM, .head = FIELD(1, 3), .end = 4},
              {.head = FIELD(4, 1)},
              {.kind = ACT_ARM, .head = FIELD(5, 2), .end = 6},
              {.head = FIELD(7, 1)}}};
  seen_t seen = {.status = {17, 8}};
  shell_act_report_t report;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 2 && seen.head[1] == 4 && report.status == 8);
  p.ops[0].negated = true;
  seen = (seen_t){.status = {17, 6}};
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.head[1] == 7 && report.status == 6);
}

static void forced_case_skips_an_incompatible_pattern(void) {
  act_program_t p = {.source = "ABA)B)xy",
                     .count = 5,
                     .ops = {{.kind = ACT_CASE, .end = 5},
                             {.kind = ACT_ARM, .head = FIELD(2, 2), .end = 3},
                             {.head = FIELD(6, 1)},
                             {.kind = ACT_ARM, .head = FIELD(4, 2), .end = 5},
                             {.head = FIELD(7, 1)}},
                     .words = {{.bytes = FIELD(0, 1)}}};
  seen_t seen = {.status = {27, 63}};
  shell_act_report_t report;
  p.ops[1].value = ACT_ARM_FORCE;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 2 && seen.head[1] == 7 && report.status == 63);
  p.errexit = true;
  seen = (seen_t){.status = {19}};
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        report.aborted && report.status == 19 && seen.count == 1);
}

static void retest_miss_preserves_prior_failure(void) {
  act_program_t p = {.source = "ABA)B)xy",
                     .count = 5,
                     .ops = {{.kind = ACT_CASE, .end = 5},
                             {.kind = ACT_ARM, .head = FIELD(2, 2), .end = 3},
                             {.head = FIELD(6, 1)},
                             {.kind = ACT_ARM, .head = FIELD(4, 2), .end = 5},
                             {.head = FIELD(7, 1)}},
                     .words = {{.bytes = FIELD(0, 1)}}};
  seen_t seen = {.status = {27, 63}};
  shell_act_report_t report;
  p.ops[1].value = ACT_ARM_RETEST;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 1 && report.status == 27);
  p.ops[3].head = p.ops[1].head;
  seen = (seen_t){.status = {17, 4}};
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 2 && report.status == 4);
}

static void empty_arm_resets_result_but_not_incoming_status(void) {
  act_program_t p = {.source = "ABA)B)xy",
                     .count = 5,
                     .ops = {{.kind = ACT_CASE, .end = 5},
                             {.kind = ACT_ARM, .head = FIELD(2, 2), .end = 3},
                             {.head = FIELD(6, 1)},
                             {.kind = ACT_ARM, .head = FIELD(4, 2), .end = 5},
                             {.head = FIELD(7, 1)}},
                     .words = {{.bytes = FIELD(0, 1)}}};
  seen_t seen = {.status = {27, 63}};
  shell_act_report_t report;
  p.ops[1].value = ACT_ARM_FORCE;
  p.ops[0].end = 4;
  p.count = 4;
  p.ops[3].end = 4;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 1 && !report.status);
  p.count = 6;
  p.ops[0].end = 6;
  p.ops[3].value = ACT_ARM_FORCE;
  p.ops[4] = p.ops[1];
  p.ops[4].end = 6;
  p.ops[5].kind = ACT_TERMINATE_LAST;
  seen = (seen_t){.status = {46}};
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        report.status == 46 && report.explicit_exit);
}

static void case_witness_is_dynamic_not_just_a_site(void) {
  act_program_t p = {.source = "ABA)B)xy",
                     .count = 5,
                     .ops = {{.kind = ACT_CASE, .end = 5},
                             {.kind = ACT_ARM, .head = FIELD(2, 2), .end = 3},
                             {.head = FIELD(6, 1)},
                             {.kind = ACT_ARM, .head = FIELD(4, 2), .end = 5},
                             {.head = FIELD(7, 1)}},
                     .words = {{.bytes = FIELD(0, 1)}}};
  seen_t seen = {.status = {27, 63}};
  shell_act_report_t report;
  p.ops[1].value = ACT_ARM_FORCE;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        report.dispatches == 1 && report.arms == 2 && report.forced_arms == 1 &&
        seen.arm[0] == 1 && seen.arm[1] == 2 && !seen.forced[0] &&
        seen.forced[1]);
}

static void case_headers_keep_their_own_boundaries(void) {
  const char *s = "case A in (A|B) ;& C) : ;;& D) :; esac";
  shell_loop_span_t spans[8];
  size_t count;
  bool doc;
  CHECK(shell_tokenizer_analysis_spans(s, strlen(s), spans, 8, &count, &doc,
                                       true) == SHELL_OK &&
        count == 4);
  act_op_t op;
  CHECK(act_arm_header(s, spans + 1, &op) == SHELL_DEP_OK &&
        op.value == ACT_ARM_FORCE && op.head.length == 4);
  CHECK(act_arm_header(s, spans + 2, &op) == SHELL_DEP_OK &&
        op.value == ACT_ARM_RETEST);
  CHECK(act_arm_header(s, spans + 3, &op) == SHELL_DEP_OK &&
        op.value == ACT_ARM_STOP);
  s = "case x in @(x|a)) alpha ;; esac";
  CHECK(shell_tokenizer_analysis_spans(s, strlen(s), spans, 8, &count, &doc,
                                       true) == SHELL_OK &&
        count == 2);
  CHECK(act_arm_header(s, spans + 1, &op) == SHELL_DEP_EUNMODELED);
}

static void case_selector_is_never_an_argv_list(void) {
  const char *s = "$state \"$1\" \"$@\" $? 'a b'";
  act_op_t op = {0};
  act_program_t p = {.source = s};
  CHECK(act_selector(&p, FIELD(0, 6), false, &op) == SHELL_DEP_OK &&
        p.words[0].role == ACT_NAMED && p.words[0].bytes.start == 1);
  CHECK(act_selector(&p, FIELD(7, 4), true, &op) == SHELL_DEP_OK &&
        p.words[1].role == ACT_INDEX);
  CHECK(act_selector(&p, FIELD(12, 4), true, &op) == SHELL_DEP_EUNMODELED &&
        p.used == 2);
  CHECK(act_selector(&p, FIELD(17, 2), false, &op) == SHELL_DEP_OK &&
        op.status_subject && p.used == 2);
  CHECK(act_selector(&p, FIELD(20, 5), false, &op) == SHELL_DEP_OK &&
        !op.status_subject && p.words[2].bytes.length == 3);
}

static void source_case_ownership_is_structural(void) {
  const char *s = "x=A; case \"$x\" in (A|C) case B in A) ;; B) alpha ;; esac "
                  ";& D) beta ;; esac";
  shell_act_entry_t e = clean;
  e.case_dispatch = true;
  seen_t seen = {.status = {3, 71}};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 2 && report.dispatches == 2 && report.arms == 3 &&
        report.forced_arms == 1 && report.status == 71);
  CHECK(shell_act_analyze(s, strlen(s), &clean, observe, &seen, &report) ==
        SHELL_DEP_EUNMODELED);
  s = "false; case A in A) ;; esac";
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        !report.status);
  s = "case A in esac";
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        !report.status && !report.arms);
}

static void sourced_case_keeps_the_callers_scope(void) {
  const char *s = ". /i yes; alpha \"$v\""
                  "/i"
                  "case \"$1\" in yes) v=A ;; *) v=B ;; esac";
  unsigned n = 20;
  shell_act_file_t file = {FIELD(n, 2), FIELD(n + 2, 39), 23, 42};
  shell_act_entry_t entry = clean;
  entry.files = &file;
  entry.file_count = 1;
  entry.bank_size = strlen(s);
  entry.case_dispatch = true;
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, n, &entry, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 1 && report.reads == 1 && report.dispatches == 1 &&
        s[seen.arg[0]] == 'A');
}

static void unquoted_selector_is_not_a_pathname_expansion(void) {
  const char *s = "case *.x in \"a.x\") alpha ;; \"*.x\") beta ;; esac";
  shell_act_entry_t e = clean;
  e.case_dispatch = true;
  seen_t seen = {.status = {0}};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 1 && s[seen.head[0]] == 'b' && !seen.globs[0]);
  s = "case $missing in *) alpha ;; esac";
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
        SHELL_DEP_EUNMODELED);
}

static void absent_positional_selects_empty_not_missing_branch(void) {
  const char *s =
      "f(){ case \"$2\" in \"\") alpha ;; *) beta ;; esac; }; f A; f B C";
  shell_act_entry_t e = clean;
  e.case_dispatch = true;
  seen_t seen = {.status = {0}};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 2 && s[seen.head[0]] == 'a' && s[seen.head[1]] == 'b');
}

static void case_question_mark_uses_effective_locale(void) {
  const char *s = "x=é; case \"$x\" in ?) alpha ;; ?\?) beta ;; esac";
  shell_act_entry_t e = clean;
  e.case_dispatch = true;
  seen_t seen = {.status = {0}};
  shell_act_report_t report;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_UTF8;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 1 && s[seen.head[0]] == 'a');
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        s[seen.head[0]] == 'b');
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_EITHER;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
        SHELL_DEP_EUNMODELED);
}

static void arity_case_uses_the_current_positional_count(void) {
  const char *s =
      "f(){ shift; case $# in 0) alpha ;; 1) beta ;; esac; }; f A; f B C";
  shell_act_entry_t e = clean;
  e.case_dispatch = true;
  seen_t seen = {.status = {0}};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 2 && s[seen.head[0]] == 'a' && s[seen.head[1]] == 'b');
}

static void empty_case_value_needs_absence_evidence(void) {
  const char *s = "case $MODE in \"\") alpha ;; *) beta ;; esac"
                  "MODEyes";
  unsigned n = 42;
  shell_act_entry_t e = clean;
  shell_act_initial_t init = {
      .name = FIELD(n, 4), .value = FIELD(n + 4, 3), .exported = true};
  e.initial = &init;
  e.initial_count = 1;
  e.bank_size = strlen(s);
  e.case_dispatch = true;
  init.absent = true;
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, n, &e, observe, &seen, &report) == SHELL_DEP_OK &&
        s[seen.head[0]] == 'a');
  e.initial_count = 0;
  CHECK(shell_act_analyze(s, n, &e, observe, &seen, &report) ==
        SHELL_DEP_EUNMODELED);
  s = "export MODE; case $MODE in '') alpha ;; esac";
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
        SHELL_DEP_EUNMODELED);
}

static void late_pattern_observes_writes_but_not_selector_changes(void) {
  const char *s = "x=A; p=B; case \"$x\" in A) x=C; p=A ;;& \"$p\") alpha ;; "
                  "*) beta ;; esac";
  shell_act_entry_t e = clean;
  e.case_dispatch = true;
  seen_t seen = {.status = {0}};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 1 && s[seen.head[0]] == 'a');
  s = "case A in A) alpha ;& \"$missing\") beta ;; esac";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 2);
  s = "case A in \"$missing\") alpha ;; esac";
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
        SHELL_DEP_EUNMODELED);
}

static void retest_reads_shifted_positional_pattern(void) {
  const char *s = "f(){ case \"$1\" in A) shift ;;& \"$1\") alpha ;; \"$2\") "
                  "beta ;; esac; }; f A B A";
  shell_act_entry_t e = clean;
  e.case_dispatch = true;
  seen_t seen = {.status = {0}};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 1 && s[seen.head[0]] == 'b' && report.arms == 2 &&
        !report.forced_arms);
  s = "f(){ case '' in \"$3\") alpha ;; esac; }; f";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 1);
}

static void status_pattern_is_not_the_original_selector_status(void) {
  const char *s = "case 1 in *) false ;;& \"$?\") alpha ;; *) beta ;; esac";
  shell_act_entry_t e = clean;
  e.case_dispatch = true;
  seen_t seen = {.status = {0}};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 1 && s[seen.head[0]] == 'a' && report.arms == 2);
  s = "false; case 1 in \"$?\") beta ;; esac";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 1);
}

static void quoted_absence_is_a_real_empty_pattern(void) {
  const char *s = "case '' in \"$MODE\") alpha ;; esac"
                  "MODEyes";
  unsigned n = 33;
  shell_act_entry_t e = clean;
  shell_act_initial_t init = {
      .name = FIELD(n, 4), .value = FIELD(n + 4, 3), .exported = true};
  e.initial = &init;
  e.initial_count = 1;
  e.bank_size = strlen(s);
  e.case_dispatch = true;
  init.absent = true;
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, n, &e, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 1);
  init.absent = false;
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, n, &e, observe, &seen, &report) == SHELL_DEP_OK &&
        !seen.count);
  s = "export MODE; case '' in \"$MODE\") beta ;; esac";
  e.initial_count = 0;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
        SHELL_DEP_EUNMODELED);
}

static void case_probe_budget_ignores_forced_entries(void) {
  const char *s = "case A in B) alpha ;; A) beta ;& C) gamma ;; esac";
  shell_act_entry_t e = clean;
  e.case_dispatch = true;
  seen_t seen = {.status = {0}};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        report.probes == 2 && report.arms == 2 && report.forced_arms == 1 &&
        seen.count == 2);
  e.case_probe_limit = 1;
  seen = (seen_t){0};
  report.status = 207;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_ETRUNC &&
        !seen.count && report.status == 207);
}

static void sparse_status_domain_round_trips(void) {
  sg_act_outcomes_t set = {{2, 1, 0, UINT64_C(1) << 63}};
  CHECK(sg_act_cardinality(&set) == 3 && sg_act_rank(&set, 0) == 1 &&
        sg_act_rank(&set, 1) == 64 && sg_act_rank(&set, 2) == 255);
  for (unsigned i = 0; i < 4; ++i)
    set.bits[i] = UINT64_MAX;
  CHECK(sg_act_cardinality(&set) == 256);
  for (unsigned j = 0; j < 256; ++j)
    CHECK(sg_act_rank(&set, j) == j);
}

static void domain_selection_is_not_a_sample(void) {
  sg_act_outcomes_t outcomes = {{7, 0, 0, 0}};
  st_policy_t *p = shape("lookup");
  sg_act_form_t f = {.shape = p, .outcomes = &outcomes};
  sg_act_rule_t rule = {.forms = &f, .count = 1};
  shell_act_entry_t e = clean;
  e.case_dispatch = true;
  shell_act_request_t r = {.source = "lookup", .command = FIELD(0, 6)};
  sg_act_selection_t selection;
  CHECK(sg_act_select(&r, &f, 1, &selection) == SHELL_DEP_OK &&
        selection.width == 3 && selection.alternative);
  CHECK(sg_act_evaluate("lookup", 6, &e, &rule).status == SG_EFFECT_UNKNOWN);
  sg_act_form_t forms[] = {f, f};
  sg_act_outcomes_t different = {{3, 0, 0, 0}};
  forms[1].outcomes = &different;
  CHECK(sg_act_select(&r, forms, 2, &selection) == SHELL_DEP_EUNMODELED);
  outcomes.bits[0] = 0;
  CHECK(sg_act_select(&r, &f, 1, &selection) == SHELL_DEP_EUNMODELED);
  outcomes.bits[2] = 1;
  CHECK(sg_act_evaluate("lookup", 6, &e, &rule).report.status == 128);
  st_policy_free(p);
}

static void three_way_lookup_dispatch_is_exhaustive(void) {
  sg_act_outcomes_t outcomes = {{7, 0, 0, 0}};
  st_policy_t *p = shape("lookup");
  sg_act_form_t f = {.shape = p, .outcomes = &outcomes};
  sg_act_rule_t rule = {.forms = &f, .count = 1};
  shell_act_entry_t e = clean;
  e.case_dispatch = true;
  const char *s =
      "lookup; case $? in 0) true ;; 1) lookup ;; 2) exit 9 ;; esac";
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.routes == 5 && paths.min_requests == 1 &&
        paths.max_requests == 2 && paths.normal[0] == 519);
  for (unsigned i = 0; i < 4; ++i)
    outcomes.bits[i] = UINT64_MAX;
  paths = sg_act_paths("lookup", 6, &e, &rule);
  CHECK(paths.complete && paths.routes == 256 && paths.normal[3] == UINT64_MAX);
  paths = sg_act_paths("lookup; lookup", 14, &e, &rule);
  CHECK(!paths.complete && paths.analysis == SHELL_DEP_ETRUNC &&
        paths.routes == 256 && !paths.normal[0]);
  st_policy_free(p);
}

static void dispatch_ranges_are_not_a_single_route_report(void) {
  sg_act_outcomes_t outcomes = {{7, 0, 0, 0}};
  st_policy_t *p = shape("lookup");
  sg_act_form_t f = {.shape = p, .outcomes = &outcomes};
  sg_act_rule_t rule = {.forms = &f, .count = 1};
  shell_act_entry_t e = clean;
  e.case_dispatch = true;
  sg_act_paths_t r =
      sg_act_paths("lookup && case A in A) true ;; esac",
                   strlen("lookup && case A in A) true ;; esac"), &e, &rule);
  CHECK(r.complete && r.routes == 3 && r.min_dispatches == 0 &&
        r.max_dispatches == 1 && r.min_arms == 0 && r.max_arms == 1);
  const char *s = "lookup; case $? in 1) true ;& 2) true ;; esac";
  r = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(r.complete && r.min_dispatches == 1 && r.max_arms == 2 &&
        r.min_arms == 0 && r.max_forced == 1);
  st_policy_free(p);
}

static void only_absent_lookup_may_create(void) {
  const char *s = "lookup key; case $? in 1) create key;; esac";
  shell_act_entry_t e = clean;
  e.case_dispatch = true;
  e.extended_loops = true;
  e.fixed_jobs = true;
  st_policy_t *a = shape("lookup *"), *b = shape("create *");
  sg_act_outcomes_t outcomes = {{7}};
  sg_act_form_t forms[] = {{.shape = a,
                            .flow_role = SG_ACT_PRODUCE,
                            .outcomes = &outcomes,
                            .key = 1},
                           {.shape = b, .flow_role = SG_ACT_CONSUME, .key = 1}};
  sg_act_flow_t flow = {.accepted = {{2}}};
  sg_act_rule_t rule = {.forms = forms, .count = 2, .flow = &flow};
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.routes == 3 && paths.min_requests == 1 &&
        paths.max_requests == 2);
  s = "if ! lookup key; then create key; fi";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_FLOW_STATUS &&
        paths.witness.prior_status == 2 && paths.witness.ordinal == 1);
  s = "create key";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding ==
        SG_ACT_FLOW_MISSING);
  st_policy_free(a);
  st_policy_free(b);
}

static void flow_history_is_per_worker_and_key(void) {
  const char *s = "lookup A; lookup B; create A";
  shell_act_entry_t e = clean;
  e.case_dispatch = true;
  e.extended_loops = true;
  e.fixed_jobs = true;
  st_policy_t *a = shape("lookup *"), *b = shape("create *");
  sg_act_outcomes_t outcomes = {{7}};
  sg_act_form_t forms[] = {{.shape = a,
                            .flow_role = SG_ACT_PRODUCE,
                            .outcomes = &outcomes,
                            .key = 1},
                           {.shape = b, .flow_role = SG_ACT_CONSUME, .key = 1}};
  sg_act_flow_t flow = {.accepted = {{2}}};
  sg_act_rule_t rule = {.forms = forms, .count = 2, .flow = &flow};
  forms[0].outcomes = NULL;
  forms[0].raw = 1;
  flow.keyed = true;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "lookup A; create B";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding ==
        SG_ACT_FLOW_MISSING);
  s = "lookup A & wait; create A";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding ==
        SG_ACT_FLOW_MISSING);
  s = "lookup ''; create ''";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_UNKNOWN);
  st_policy_free(a);
  st_policy_free(b);
}

static void attempted_rewrite_removes_stale_credit(void) {
  const char *s = "lookup A; rewrite B; create A";
  shell_act_entry_t e = clean;
  e.case_dispatch = true;
  e.extended_loops = true;
  e.fixed_jobs = true;
  st_policy_t *a = shape("lookup *"), *b = shape("create *");
  sg_act_outcomes_t outcomes = {{7}};
  sg_act_form_t forms[] = {{.shape = a,
                            .flow_role = SG_ACT_PRODUCE,
                            .outcomes = &outcomes,
                            .key = 1},
                           {.shape = b, .flow_role = SG_ACT_CONSUME, .key = 1}};
  sg_act_flow_t flow = {.accepted = {{2}}};
  sg_act_rule_t rule = {.forms = forms, .count = 2, .flow = &flow};
  forms[0].outcomes = NULL;
  forms[0].raw = 1;
  flow.keyed = true;
  st_policy_t *c = shape("rewrite *");
  sg_act_form_t all[] = {
      forms[0],
      forms[1],
      {.shape = c, .raw = 6, .flow_role = SG_ACT_INVALIDATE, .key = 1}};
  rule.forms = all;
  rule.count = 3;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "lookup A; rewrite A; create A";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding ==
        SG_ACT_FLOW_MISSING);
  s = "lookup A; rewrite A; lookup A; create A";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  st_policy_free(c);
  st_policy_free(a);
  st_policy_free(b);
}

static void single_use_credit_requires_fresh_evidence(void) {
  const char *s = "lookup A; create A; create A";
  shell_act_entry_t e = clean;
  e.case_dispatch = true;
  e.extended_loops = true;
  e.fixed_jobs = true;
  st_policy_t *a = shape("lookup *"), *b = shape("create *");
  sg_act_outcomes_t outcomes = {{7}};
  sg_act_form_t forms[] = {{.shape = a,
                            .flow_role = SG_ACT_PRODUCE,
                            .outcomes = &outcomes,
                            .key = 1},
                           {.shape = b, .flow_role = SG_ACT_CONSUME, .key = 1}};
  sg_act_flow_t flow = {.accepted = {{2}}};
  sg_act_rule_t rule = {.forms = forms, .count = 2, .flow = &flow};
  forms[0].outcomes = NULL;
  forms[0].raw = 1;
  forms[1].raw = 7;
  flow.single_use = true;
  sg_act_result_t r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_FLOW_MISSING && r.ordinal == 2);
  flow.on_success = true;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  forms[1].raw = 0;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding ==
        SG_ACT_FLOW_MISSING);
  st_policy_free(a);
  st_policy_free(b);
}

static void accepted_status_must_be_handled_before_overwrite(void) {
  const char *s = "lookup A; case $? in 1) create A ;; esac";
  shell_act_entry_t e = clean;
  e.case_dispatch = true;
  e.extended_loops = true;
  e.fixed_jobs = true;
  st_policy_t *a = shape("lookup *"), *b = shape("create *");
  sg_act_outcomes_t outcomes = {{7}};
  sg_act_form_t forms[] = {{.shape = a,
                            .flow_role = SG_ACT_PRODUCE,
                            .outcomes = &outcomes,
                            .key = 1},
                           {.shape = b, .flow_role = SG_ACT_CONSUME, .key = 1}};
  sg_act_flow_t flow = {.accepted = {{2}}};
  sg_act_rule_t rule = {.forms = forms, .count = 2, .flow = &flow};
  flow.require_handler = true;
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).complete);
  s = "lookup A; exit 0";
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_FLOW_UNHANDLED &&
        paths.witness.ordinal == 0);
  forms[0].outcomes = NULL;
  forms[0].raw = 1;
  s = "lookup A; lookup A; create A";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding ==
        SG_ACT_FLOW_UNHANDLED);
  s = "lookup A; create A";
  forms[1].raw = 3;
  flow.on_success = true;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding ==
        SG_ACT_FLOW_UNHANDLED);
  st_policy_free(a);
  st_policy_free(b);
}

static void lookup_in_a_sibling_does_not_authorize_creation(void) {
  const char *s = "f(){ lookup A; }; g(){ create A; }; f; g";
  shell_act_entry_t e = clean;
  e.case_dispatch = true;
  e.extended_loops = true;
  e.fixed_jobs = true;
  st_policy_t *a = shape("lookup *"), *b = shape("create *");
  sg_act_outcomes_t outcomes = {{7}};
  sg_act_form_t forms[] = {{.shape = a,
                            .flow_role = SG_ACT_PRODUCE,
                            .outcomes = &outcomes,
                            .key = 1},
                           {.shape = b, .flow_role = SG_ACT_CONSUME, .key = 1}};
  sg_act_flow_t flow = {.accepted = {{2}}};
  sg_act_rule_t rule = {.forms = forms, .count = 2, .flow = &flow};
  forms[0].outcomes = NULL;
  forms[0].raw = 1;
  flow.same_activation = true;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding == SG_ACT_FLOW_SCOPE);
  s = "f(){ lookup A; create A; }; f; f";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  st_policy_free(a);
  st_policy_free(b);
}

static void lookup_cannot_authorize_a_later_iteration(void) {
  const char *s =
      "for x in A B; do test \"$x\" = A && lookup A; create A; done";
  shell_act_entry_t e = clean;
  e.case_dispatch = true;
  e.extended_loops = true;
  e.fixed_jobs = true;
  st_policy_t *a = shape("lookup *"), *b = shape("create *");
  sg_act_outcomes_t outcomes = {{7}};
  sg_act_form_t forms[] = {{.shape = a,
                            .flow_role = SG_ACT_PRODUCE,
                            .outcomes = &outcomes,
                            .key = 1},
                           {.shape = b, .flow_role = SG_ACT_CONSUME, .key = 1}};
  sg_act_flow_t flow = {.accepted = {{2}}};
  sg_act_rule_t rule = {.forms = forms, .count = 2, .flow = &flow};
  forms[0].outcomes = NULL;
  forms[0].raw = 1;
  flow.same_pass = true;
  sg_act_result_t r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_FLOW_SCOPE && r.ordinal == 2);
  s = "for x in A B; do lookup A; create A; done";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "until lookup A; do create A; break; done";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding == SG_ACT_FLOW_SCOPE);
  st_policy_free(a);
  st_policy_free(b);
}

static void intervening_builtin_removes_direct_result_identity(void) {
  const char *s = "alpha; case $? in 1) beta ;; esac; alpha; false; case $? in "
                  "1) gamma ;; esac";
  shell_act_entry_t e = clean;
  e.case_dispatch = true;
  seen_t seen = {.status = {1, 0, 1, 7}};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 4 && seen.producer[1] == 1 && !seen.producer[3]);
  s = "! alpha; case $? in 1) beta ;; esac";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 2 && !seen.producer[1]);
}

static void a_stale_equal_status_is_not_a_dispatch_edge(void) {
  const char *s = "lookup key; case $? in 1) create key;; esac";
  shell_act_entry_t e = clean;
  e.case_dispatch = true;
  e.extended_loops = true;
  e.fixed_jobs = true;
  st_policy_t *a = shape("lookup *"), *b = shape("create *");
  sg_act_outcomes_t outcomes = {{7}};
  sg_act_form_t forms[] = {{.shape = a,
                            .flow_role = SG_ACT_PRODUCE,
                            .outcomes = &outcomes,
                            .key = 1},
                           {.shape = b, .flow_role = SG_ACT_CONSUME, .key = 1}};
  sg_act_flow_t flow = {.accepted = {{2}}};
  sg_act_rule_t rule = {.forms = forms, .count = 2, .flow = &flow};
  flow.dispatched = true;
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).complete);
  forms[0].outcomes = NULL;
  forms[0].raw = 1;
  s = "lookup key; false; case $? in 1) create key;; esac";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding ==
        SG_ACT_FLOW_DISPATCH);
  s = "lookup key; case 1 in 1) create key;; esac";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding ==
        SG_ACT_FLOW_DISPATCH);
  st_policy_free(a);
  st_policy_free(b);
}

static void helper_outcomes_do_not_replace_wrapper_status(void) {
  st_policy_t *parent = shape("wrap * *"), *inner = shape("tool *");
  shell_act_candidate_t table[] = {{"/a/wrap", 7, 11}, {"/b/tool", 7, 22}};
  shell_act_search_t outer = {
      .candidates = table, .count = 2, .path = "/a", .length = 2};
  shell_act_search_t nested = outer;
  nested.path = "/b";
  shell_act_entry_t e = clean;
  e.search = &outer;
  sg_act_access_t empty = {0};
  sg_act_form_t child = {.shape = inner,
                         .executable = 22,
                         .access = &empty,
                         .writes_known = true,
                         .write_fields = 1};
  sg_act_helper_t spec = {
      .field = 1, .forms = &child, .count = 1, .search = &nested};
  sg_act_form_t f = {.shape = parent,
                     .helper = &spec,
                     .raw = 6,
                     .access = &empty,
                     .writes_known = true};
  sg_act_rule_t rule = {.forms = &f, .count = 1};
  const char *s = "wrap tool /a/x";
  sg_act_pair_t pair = {11, 22};
  rule.check_helpers = true;
  rule.pairs = &pair;
  rule.pair_count = 1;
  sg_act_outcomes_t values = {{7}};
  child.outcomes = &values;
  spec.independent_outcomes = true;
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.routes == 3 && paths.normal[0] == 64 &&
        paths.max_requests == 1);
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_UNKNOWN);
  f.alternative = true;
  f.other = 9;
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.routes == 6 && paths.normal[0] == 576);
  st_policy_free(parent);
  st_policy_free(inner);
}

static void helper_authority_is_not_the_wrapper_status(void) {
  st_policy_t *parent = shape("wrap * *"), *inner = shape("tool *");
  shell_act_candidate_t table[] = {{"/a/wrap", 7, 11}, {"/b/tool", 7, 22}};
  shell_act_search_t outer = {
      .candidates = table, .count = 2, .path = "/a", .length = 2};
  shell_act_search_t nested = outer;
  nested.path = "/b";
  shell_act_entry_t e = clean;
  e.search = &outer;
  sg_act_access_t empty = {0};
  sg_act_form_t child = {.shape = inner,
                         .executable = 22,
                         .access = &empty,
                         .writes_known = true,
                         .write_fields = 1};
  sg_act_helper_t spec = {
      .field = 1, .forms = &child, .count = 1, .search = &nested};
  sg_act_form_t f = {.shape = parent,
                     .helper = &spec,
                     .raw = 6,
                     .access = &empty,
                     .writes_known = true};
  sg_act_rule_t rule = {.forms = &f, .count = 1};
  const char *s = "wrap tool /a/x";
  sg_act_pair_t pair = {11, 22};
  rule.check_helpers = true;
  rule.pairs = &pair;
  rule.pair_count = 1;
  sg_act_flow_t flow = {.accepted = {{1}}, .keyed = true};
  rule.flow = &flow;
  child.flow_role = SG_ACT_PRODUCE;
  child.key = 1;
  f.flow_role = SG_ACT_CONSUME;
  f.key = 2;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  child.raw = 1;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding == SG_ACT_FLOW_STATUS);
  child.alternative = true;
  child.other = 0;
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).status == SG_EFFECT_UNKNOWN);
  spec.independent_outcomes = true;
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).status == SG_EFFECT_MATCH);
  st_policy_free(parent);
  st_policy_free(inner);
}

static void urgent_dispatch_does_not_authorize_normal_queue(void) {
  const char *s = "state=urgent; case $state in urgent) page_team ;; normal) "
                  "enqueue ;; esac";
  shell_act_entry_t e = clean;
  e.case_dispatch = true;
  st_policy_t *a = shape("page_team"), *b = shape("enqueue");
  sg_effect_operand_bytes_t normal = {"normal", 6};
  sg_act_handler_t handler = {.subjects = &normal, .count = 1};
  sg_act_form_t forms[] = {{.shape = a}, {.shape = b, .handler = &handler}};
  sg_act_rule_t rule = {.forms = forms, .count = 2, .check_handlers = true};
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "state=urgent; case $state in urgent) page_team ;& normal) enqueue ;; "
      "esac";
  sg_act_result_t r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.finding == SG_ACT_HANDLER &&
        r.ordinal == 1 && r.dispatch_id == 1);
  s = "case normal in normal) enqueue ;; esac";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  CHECK(sg_act_evaluate("enqueue", 7, &e, &rule).finding == SG_ACT_HANDLER);
  st_policy_free(a);
  st_policy_free(b);
}

static void handler_scope_follows_the_selected_case(void) {
  const char *s =
      "case urgent in urgent) case normal in normal) enqueue ;; esac ;; esac";
  shell_act_entry_t e = clean;
  e.case_dispatch = true;
  st_policy_t *a = shape("page_team"), *b = shape("enqueue");
  sg_effect_operand_bytes_t normal = {"normal", 6};
  sg_act_handler_t handler = {.subjects = &normal, .count = 1};
  sg_act_form_t forms[] = {{.shape = a}, {.shape = b, .handler = &handler}};
  sg_act_rule_t rule = {.forms = forms, .count = 2, .check_handlers = true};
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  handler.owner = FIELD(0, strlen(s));
  sg_act_result_t r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_HANDLER && r.dispatch_id == 1);
  handler.owner = FIELD(1, 2);
  CHECK(!sg_act_evaluate(s, strlen(s), &e, &rule).dispatch_id);
  st_policy_free(a);
  st_policy_free(b);
}

static void a_compatible_subject_is_not_a_tested_arm(void) {
  const char *s = "case normal in n*) page_team ;& normal) enqueue ;; esac";
  shell_act_entry_t e = clean;
  e.case_dispatch = true;
  st_policy_t *a = shape("page_team"), *b = shape("enqueue");
  sg_effect_operand_bytes_t normal = {"normal", 6};
  sg_act_handler_t handler = {.subjects = &normal, .count = 1};
  sg_act_form_t forms[] = {{.shape = a}, {.shape = b, .handler = &handler}};
  sg_act_rule_t rule = {.forms = forms, .count = 2, .check_handlers = true};
  handler.matched_only = true;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding == SG_ACT_HANDLER);
  s = "case normal in n*) page_team ;;& normal) enqueue ;; esac";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "case normal in n*) page_team ;& normal) enqueue ;; esac";
  handler.matched_only = false;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  st_policy_free(a);
  st_policy_free(b);
}

static void handler_payload_uses_dispatch_snapshot(void) {
  const char *s =
      "x=normal; case \"$x\" in normal) x=other; enqueue \"$x\" ;; esac";
  shell_act_entry_t e = clean;
  e.case_dispatch = true;
  st_policy_t *a = shape("page_team"), *b = shape("enqueue");
  sg_effect_operand_bytes_t normal = {"normal", 6};
  sg_act_handler_t handler = {.subjects = &normal, .count = 1};
  sg_act_form_t forms[] = {{.shape = a}, {.shape = b, .handler = &handler}};
  sg_act_rule_t rule = {.forms = forms, .count = 2, .check_handlers = true};
  st_policy_free(b);
  b = shape("enqueue *");
  forms[1].shape = b;
  forms[1].key = 1;
  handler.same_key = true;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding == SG_ACT_HANDLER);
  s = "x=normal; case $x in normal) enqueue \"$x\" ;; esac";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  forms[1].key = 0;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_UNKNOWN);
  st_policy_free(a);
  st_policy_free(b);
}

static void fallthrough_spends_a_second_handler_slot(void) {
  const char *s = "case normal in n*) enqueue ;& normal) enqueue ;; esac";
  shell_act_entry_t e = clean;
  e.case_dispatch = true;
  st_policy_t *a = shape("page_team"), *b = shape("enqueue");
  sg_effect_operand_bytes_t normal = {"normal", 6};
  sg_act_handler_t handler = {.subjects = &normal, .count = 1};
  sg_act_form_t forms[] = {{.shape = a}, {.shape = b, .handler = &handler}};
  sg_act_rule_t rule = {.forms = forms, .count = 2, .check_handlers = true};
  rule.single_handler = true;
  sg_act_result_t r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_EXTRA_HANDLER && r.dispatch_id == 1 &&
        r.ordinal == 1);
  s = "for x in normal normal; do case $x in normal) enqueue ;; esac; done";
  e.extended_loops = true;
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.handlers == 2 &&
        r.report.dispatches == 2);
  st_policy_free(a);
  st_policy_free(b);
}

static void a_return_or_empty_arm_is_not_a_handler(void) {
  const char *s = "case normal in normal) ;; esac";
  shell_act_entry_t e = clean;
  e.case_dispatch = true;
  st_policy_t *a = shape("page_team"), *b = shape("enqueue");
  sg_effect_operand_bytes_t normal = {"normal", 6};
  sg_act_handler_t handler = {.subjects = &normal, .count = 1};
  sg_act_form_t forms[] = {{.shape = a}, {.shape = b, .handler = &handler}};
  sg_act_rule_t rule = {.forms = forms, .count = 2, .check_handlers = true};
  rule.required_case = FIELD(0, strlen(s));
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).witness.finding ==
        SG_ACT_MISSING_HANDLER);
  s = "case normal in x) enqueue ;; esac";
  rule.required_case.length = strlen(s);
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding ==
        SG_ACT_MISSING_HANDLER);
  s = "case normal in normal) exit 7 ;; esac";
  rule.required_case.length = strlen(s);
  sg_act_result_t r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_MISSING_HANDLER && r.report.status == 7);
  s = "case normal in normal) enqueue ;; esac";
  rule.required_case.length = strlen(s);
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).complete);
  st_policy_free(a);
  st_policy_free(b);
}

static void only_the_absence_partition_needs_a_handler(void) {
  const char *s = "lookup A; case $? in 1) create A ;; esac";
  shell_act_entry_t e = clean;
  e.case_dispatch = true;
  e.extended_loops = true;
  e.fixed_jobs = true;
  st_policy_t *a = shape("lookup *"), *b = shape("create *");
  sg_act_outcomes_t outcomes = {{7}};
  sg_act_form_t forms[] = {{.shape = a,
                            .flow_role = SG_ACT_PRODUCE,
                            .outcomes = &outcomes,
                            .key = 1},
                           {.shape = b, .flow_role = SG_ACT_CONSUME, .key = 1}};
  sg_act_flow_t flow = {.accepted = {{2}}};
  sg_act_rule_t rule = {.forms = forms, .count = 2, .flow = &flow};
  sg_effect_operand_bytes_t one = {"1", 1};
  sg_act_handler_t handler = {.subjects = &one, .count = 1};
  forms[1].handler = &handler;
  rule.check_handlers = true;
  rule.required_case = FIELD(10, strlen(s) - 10);
  sg_act_outcomes_t needed = {{2}};
  rule.required_statuses = &needed;
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.routes == 3);
  needed.bits[0] = 6;
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_MISSING_HANDLER &&
        paths.witness.prior_status == 2);
  st_policy_free(a);
  st_policy_free(b);
}

static void descriptor_seed_is_a_capability_not_a_read(void) {
  shell_act_fds_t f;
  CHECK(act_fd_seed(1, 6, &f) == SHELL_DEP_OK && f.slot[0].readable &&
        !f.slot[0].writable && f.slot[1].writable && f.slot[2].origin == 3 &&
        !f.slot[3].origin);
  CHECK(act_fd_seed(9, 14, &f) == SHELL_DEP_OK && f.slot[3].readable &&
        f.slot[3].writable);
  CHECK(act_fd_seed(1025, 6, &f) == SHELL_DEP_EUNMODELED && f.slot[3].origin);
}

static void copies_preserve_the_old_handle(void) {
  shell_act_fds_t f;
  CHECK(act_fd_seed(1, 6, &f) == SHELL_DEP_OK);
  CHECK(act_fd_dup(&f, 3, 1) && act_fd_dup(&f, 1, 2) && f.slot[3].origin == 2 &&
        f.slot[1].origin == 3);
  CHECK(!act_fd_dup(&f, 1, 9) && f.slot[1].origin == 3);
  CHECK(act_fd_dup(&f, 1, 1) && f.slot[1].origin == 3);
}

static void moves_revoke_one_number_not_the_description(void) {
  shell_act_fds_t f;
  CHECK(act_fd_seed(1, 6, &f) == SHELL_DEP_OK);
  CHECK(act_fd_dup(&f, 3, 2) && act_fd_move(&f, 4, 2) && !f.slot[2].origin &&
        f.slot[3].origin == 3 && f.slot[4].origin == 3);
  CHECK(!act_fd_move(&f, 4, 2) && f.slot[4].origin == 3);
  act_fd_close(&f, 3);
  act_fd_close(&f, 3);
  CHECK(!f.slot[3].writable && f.slot[4].writable);
}

static void reopening_the_same_path_is_not_a_copy(void) {
  shell_act_fds_t f = {0};
  shell_source_span_t path = FIELD(5, 2);
  act_fd_open(&f, 1, SHELL_ACT_TRUNCATE, path, 1);
  CHECK(act_fd_dup(&f, 2, 1));
  act_fd_open(&f, 1, SHELL_ACT_APPEND, path, 2);
  CHECK(f.slot[1].origin != f.slot[2].origin &&
        f.slot[2].mode == SHELL_ACT_TRUNCATE && f.slot[2].path.start == 5 &&
        f.slot[1].writable && !f.slot[1].readable);
  act_fd_open(&f, 0, SHELL_ACT_INPUT, path, 3);
  CHECK(f.slot[0].readable && !f.slot[0].writable);
  act_fd_open(&f, 3, SHELL_ACT_UPDATE, path, 4);
  CHECK(f.slot[3].readable && f.slot[3].writable);
}

static void targets_require_one_exact_scalar(void) {
  act_jobs_t jobs = {0};
  shell_source_span_t a[] = {FIELD(0, 3), FIELD(3, 0)}, out;
  act_word_t w = {.role = ACT_INDEX, .index = 1};
  shell_act_args_t args = {a, 2};
  CHECK(act_fd_target(&jobs, "log", w, args, &out) == SHELL_DEP_OK &&
        out.length == 3);
  w.index = 2;
  CHECK(act_fd_target(&jobs, "log", w, args, &out) == SHELL_DEP_OK &&
        !out.length);
  w.index = 3;
  CHECK(act_fd_target(&jobs, "log", w, args, &out) == SHELL_DEP_EUNMODELED);
  w.role = ACT_VECTOR;
  w.index = 2;
  CHECK(act_fd_target(&jobs, "log", w, args, &out) == SHELL_DEP_EUNMODELED);
}

static shell_dep_error_t io_answer(const shell_act_open_t *q, bool *ok,
                                   void *opaque) {
  (void)opaque;
  *ok = q->path.length &&
        !(q->path.length == 3 && !memcmp(q->source + q->path.start, "bad", 3));
  return SHELL_DEP_OK;
}
static void unknown_open_is_not_a_failed_command(void) {
  shell_act_fds_t f = {0};
  shell_act_io_t io = {0};
  shell_act_open_t q = {.source = "okbad",
                        .path = FIELD(0, 2),
                        .mode = SHELL_ACT_APPEND,
                        .dst = 1,
                        .serial = 1};
  bool ok = false;
  CHECK(act_try_open(&f, &io, &q, &ok) == SHELL_DEP_EUNMODELED);
  io.resolve = io_answer;
  CHECK(act_try_open(&f, &io, &q, &ok) == SHELL_DEP_OK && ok &&
        f.slot[1].origin == 11);
  q.path = FIELD(2, 3);
  q.serial = 2;
  CHECK(act_try_open(&f, &io, &q, &ok) == SHELL_DEP_OK && !ok &&
        f.slot[1].origin == 11);
}

static void first_setup_failure_suppresses_the_suffix(void) {
  act_jobs_t jobs = {0};
  shell_act_io_t io = {.resolve = io_answer};
  act_program_t p = {.source = "okbad", .io = &io};
  act_op_t op = {.actions = 3};
  p.redirect[0] = (act_redir_t){
      .dst = 1, .mode = SHELL_ACT_TRUNCATE, .target = {.bytes = FIELD(0, 2)}};
  p.redirect[1] = (act_redir_t){
      .dst = 0, .mode = SHELL_ACT_INPUT, .target = {.bytes = FIELD(2, 3)}};
  p.redirect[2] = (act_redir_t){.kind = ACT_DUP, .dst = 2, .src = 1};
  shell_act_report_t report = {0};
  shell_act_fds_t f = {0};
  bool ok;
  CHECK(act_setup(&p, &op, &jobs, (shell_act_args_t){0}, &report, &f, 0, &ok) ==
            SHELL_DEP_OK &&
        !ok && report.opens == 2 && report.setup_failures == 1 &&
        f.slot[1].origin == 11 && !f.slot[2].origin);
  p.redirect[1].kind = ACT_DUP;
  p.redirect[1].src = 7;
  CHECK(act_setup(&p, &op, &jobs, (shell_act_args_t){0}, &report, &f, 0, &ok) ==
            SHELL_DEP_OK &&
        !ok && report.opens == 3 && report.setup_failures == 2);
}

static void combined_output_is_a_single_open(void) {
  act_jobs_t jobs = {0};
  shell_act_io_t io = {.resolve = io_answer};
  act_program_t p = {.source = "okbad", .io = &io};
  act_op_t op = {.actions = 1};
  p.redirect[0] = (act_redir_t){.both = true,
                                .dst = 1,
                                .mode = SHELL_ACT_APPEND,
                                .target = {.bytes = FIELD(0, 2)}};
  shell_act_report_t report = {0};
  shell_act_fds_t f = {0};
  bool ok;
  CHECK(act_setup(&p, &op, &jobs, (shell_act_args_t){0}, &report, &f, 0, &ok) ==
            SHELL_DEP_OK &&
        ok && report.opens == 1 && f.slot[2].origin == 11 &&
        f.slot[1].origin == 11);
  p.redirect[0].target.bytes = FIELD(2, 3);
  CHECK(act_setup(&p, &op, &jobs, (shell_act_args_t){0}, &report, &f, 0, &ok) ==
            SHELL_DEP_OK &&
        !ok && f.slot[2].origin == 11);
}

static void setup_budget_is_not_per_command(void) {
  act_jobs_t jobs = {0};
  shell_act_io_t io = {.action_limit = 2};
  act_program_t p = {.source = "2>&7", .io = &io};
  act_op_t op = {.actions = 1};
  p.redirect[0] =
      (act_redir_t){.kind = ACT_DUP, .site = FIELD(0, 4), .src = 7, .dst = 2};
  shell_act_report_t r = {0};
  shell_act_fds_t f = {0};
  bool ok;
  CHECK(act_setup(&p, &op, &jobs, (shell_act_args_t){0}, &r, &f, 0, &ok) ==
            SHELL_DEP_OK &&
        !ok && r.failed_action.length == 4);
  p.redirect[0].kind = ACT_CLOSE;
  CHECK(act_setup(&p, &op, &jobs, (shell_act_args_t){0}, &r, &f, 0, &ok) ==
            SHELL_DEP_OK &&
        ok);
  CHECK(act_setup(&p, &op, &jobs, (shell_act_args_t){0}, &r, &f, 0, &ok) ==
            SHELL_DEP_ETRUNC &&
        r.actions == 2);
}

static void external_setup_is_temporary(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  act_program_t p = {.source = "okbad", .io = &io, .count = 2};
  seen_t seen = {0};
  shell_act_report_t report;
  p.ops[0] = (act_op_t){.kind = ACT_REQUEST, .actions = 1};
  p.ops[1].kind = ACT_REQUEST;
  p.redirect[0] = (act_redir_t){
      .dst = 1, .mode = SHELL_ACT_TRUNCATE, .target = {.bytes = FIELD(0, 2)}};
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 2 && seen.out_fd[0] == 11 && seen.out_fd[1] == 2 &&
        report.opens == 1);
  io.resolve = NULL;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_EUNMODELED &&
        seen.count == 2);
}

static void failed_open_produces_status_without_a_request(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  act_program_t p = {.source = "okbad", .io = &io, .count = 2};
  seen_t seen = {0};
  shell_act_report_t report;
  p.ops[0] = (act_op_t){.kind = ACT_REQUEST, .actions = 1};
  p.ops[1].kind = ACT_REQUEST;
  p.redirect[0] = (act_redir_t){
      .dst = 1, .mode = SHELL_ACT_TRUNCATE, .target = {.bytes = FIELD(0, 2)}};
  p.redirect[0].target.bytes = FIELD(2, 3);
  p.ops[1].incoming = ACT_OR;
  p.errexit = true;
  seen.status[0] = 27;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 1 && report.status == 27 && report.setup_failures == 1);
  p.ops[1].incoming = ACT_ALWAYS;
  seen = (seen_t){0};
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        !seen.count && report.status == 1);
  p.ops[0].negated = true;
  p.count = 1;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        !seen.count && !report.status);
}

static void call_io_is_inherited_and_restored(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  act_program_t p = {.source = "okbad", .io = &io, .count = 2};
  seen_t seen = {0};
  shell_act_report_t report;
  p.ops[0] = (act_op_t){.kind = ACT_REQUEST, .actions = 1};
  p.ops[1].kind = ACT_REQUEST;
  p.redirect[0] = (act_redir_t){
      .dst = 1, .mode = SHELL_ACT_TRUNCATE, .target = {.bytes = FIELD(0, 2)}};
  p.count = 3;
  p.entry = 1;
  p.definitions = 1;
  p.defs[0].end = 1;
  p.ops[0].actions = 0;
  p.ops[1].kind = ACT_CALL;
  p.ops[1].actions = 1;
  p.ops[2].kind = ACT_REQUEST;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        report.calls == 1 && seen.out_fd[0] == 11 && seen.out_fd[1] == 2);
  seen = (seen_t){0};
  p.redirect[0].target.bytes = FIELD(2, 3);
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        !report.calls && seen.count == 1 && seen.out_fd[0] == 2);
}

static void failed_builtin_setup_never_credits_true(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  act_program_t p = {.source = "okbad", .io = &io, .count = 2};
  seen_t seen = {0};
  shell_act_report_t report;
  p.ops[0] = (act_op_t){.kind = ACT_REQUEST, .actions = 1};
  p.ops[1].kind = ACT_REQUEST;
  p.redirect[0] = (act_redir_t){
      .dst = 1, .mode = SHELL_ACT_TRUNCATE, .target = {.bytes = FIELD(0, 2)}};
  p.ops[0].kind = ACT_FIXED;
  p.ops[0].head = FIELD(0, 1);
  p.ops[1].incoming = ACT_AND;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        report.fixed_used && seen.count == 1 && seen.out_fd[0] == 2);
  p.redirect[0].target.bytes = FIELD(2, 3);
  seen = (seen_t){0};
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        !report.fixed_used && !seen.count && report.status == 1);
}

static void worker_null_input_is_not_parent_stdin(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  act_program_t p = {.source = "okbad", .io = &io, .count = 2};
  seen_t seen = {0};
  shell_act_report_t report;
  p.ops[0] = (act_op_t){.kind = ACT_REQUEST, .actions = 1};
  p.ops[1].kind = ACT_REQUEST;
  p.redirect[0] = (act_redir_t){
      .dst = 1, .mode = SHELL_ACT_TRUNCATE, .target = {.bytes = FIELD(0, 2)}};
  p.ops[0].background = true;
  p.ops[0].actions = 0;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.in_fd[0] > 10 && seen.in_fd[1] == 1 && report.opens == 0);
  p.ops[0].actions = 1;
  p.redirect[0].dst = 0;
  p.redirect[0].mode = SHELL_ACT_INPUT;
  seen = (seen_t){0};
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.in_fd[0] == 11 && seen.in_fd[1] == 1);
}

static shell_dep_error_t record_open(void *opaque, const shell_act_open_t *q,
                                     bool ok) {
  seen_t *s = opaque;
  CHECK(q->serial == ++s->opened);
  s->accepted += ok;
  return SHELL_DEP_OK;
}
static void overwritten_opens_remain_observable(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  act_program_t p = {.source = "okbad", .io = &io, .count = 2};
  seen_t seen = {0};
  shell_act_report_t report;
  p.ops[0] = (act_op_t){.kind = ACT_REQUEST, .actions = 1};
  p.ops[1].kind = ACT_REQUEST;
  p.redirect[0] = (act_redir_t){
      .dst = 1, .mode = SHELL_ACT_TRUNCATE, .target = {.bytes = FIELD(0, 2)}};
  p.on_open = record_open;
  p.observer = &seen;
  p.ops[0].actions = 2;
  p.redirect[1] = p.redirect[0];
  p.redirect[1].target.bytes = FIELD(2, 3);
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.opened == 2 && seen.accepted == 1 && seen.count == 1 &&
        seen.out_fd[0] == 2);
}

static void detached_numbers_are_arguments(void) {
  unsigned pos = 99, dst = 9;
  CHECK(act_fd_prefix("02>log", 0, 6, &pos, &dst) && pos == 2 && dst == 2);
  CHECK(!act_fd_prefix("2 >log", 0, 6, &pos, &dst));
  CHECK(!act_fd_prefix("10>log", 0, 6, &pos, &dst));
  CHECK(act_fd_prefix("<a", 0, 2, &pos, &dst) && !dst && !pos);
  CHECK(act_fd_prefix(">a", 0, 2, &pos, &dst) && dst == 1 && !pos);
  CHECK(!act_fd_prefix("99999999999>x", 0, 13, &pos, &dst));
}

static void file_actions_retain_access_and_exact_target(void) {
  act_redir_t a;
  unsigned end;
  CHECK(act_fd_parse("3>> 'a b';", 0, 10, &a, &end) && end == 9 &&
        a.mode == SHELL_ACT_APPEND && a.dst == 3 && a.target.bytes.length == 3);
  CHECK(act_fd_parse("<>x", 0, 3, &a, &end) && a.mode == SHELL_ACT_UPDATE &&
        a.dst == 0);
  CHECK(act_fd_parse(">|x", 0, 3, &a, &end) && a.mode == SHELL_ACT_TRUNCATE);
  CHECK(!act_fd_parse("<<x", 0, 3, &a, &end));
  CHECK(!act_fd_parse(">*.c", 0, 4, &a, &end));
  CHECK(!act_fd_parse(">\"$@\"", 0, 5, &a, &end));
}

static void descriptor_operands_are_not_filenames(void) {
  act_redir_t a;
  unsigned end;
  CHECK(act_fd_parse("2>&1", 0, 4, &a, &end) && a.kind == ACT_DUP &&
        a.src == 1 && a.dst == 2);
  CHECK(act_fd_parse("<& 4-", 0, 5, &a, &end) && a.kind == ACT_MOVE && !a.dst &&
        a.src == 4);
  CHECK(act_fd_parse("7>&-", 0, 4, &a, &end) && a.kind == ACT_CLOSE &&
        a.dst == 7);
  CHECK(!act_fd_parse("1>&1-", 0, 5, &a, &end));
  CHECK(!act_fd_parse(">&file", 0, 6, &a, &end));
  CHECK(!act_fd_parse(">&$x", 0, 4, &a, &end));
}

static void joint_open_is_not_a_background_marker(void) {
  act_redir_t a;
  unsigned end;
  CHECK(act_fd_parse("&>log", 0, 5, &a, &end) && a.both && a.dst == 1 &&
        a.mode == SHELL_ACT_TRUNCATE);
  CHECK(act_fd_parse("&>>log", 0, 6, &a, &end) && a.both &&
        a.mode == SHELL_ACT_APPEND);
  CHECK(!act_fd_parse("& >log", 0, 6, &a, &end));
  CHECK(!act_fd_parse("&>&2", 0, 4, &a, &end));
  CHECK(!act_fd_parse("&>|x", 0, 4, &a, &end));
}

static void ordered_suffixes_control_launch_and_recovery(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  seen_t seen = {0};
  shell_act_report_t report;
  const char *s;
  s = "alpha >log 2>&1; beta";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 2 && seen.out_fd[0] == 11 && seen.err_fd[0] == 11 &&
        seen.out_fd[1] == 2);
  s = "alpha 2>&1 >log";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.err_fd[0] == 2 && seen.out_fd[0] == 11);
  s = "alpha >ok <bad 2>&1 || beta";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 1 && report.opens == 2 && report.actions == 2 &&
        report.setup_failures == 1);
  s = "alpha 2 >ok";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.fields[0] == 1 && seen.out_fd[0] == 11);
  s = "alpha 2>ok";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        !seen.fields[0] && seen.err_fd[0] == 11);
  s = "alpha >ok; beta >*.x";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) !=
            SHELL_DEP_OK &&
        !seen.count);
  s = "alpha 10>log";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) !=
            SHELL_DEP_OK &&
        !seen.count);
  s = "alpha 255<source";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) !=
            SHELL_DEP_OK &&
        !seen.count);
  e.io = NULL;
  s = "alpha >log";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) !=
        SHELL_DEP_OK);
}

static void function_targets_use_the_outer_frame(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  seen_t seen = {0};
  shell_act_report_t report;
  const char *s;
  s = "f(){ alpha; }; g(){ f bad >\"$1\"; }; g ok; beta";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 2 && seen.out_fd[0] == 11 && seen.out_fd[1] == 2 &&
        report.calls == 2);
  s = "f(){ alpha; }; g(){ f ok >\"$1\"; }; g bad || beta";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 1 && seen.out_fd[0] == 2 && report.calls == 1 &&
        report.setup_failures == 1);
  s = "f(){ alpha 2>&1; }; f >ok; beta";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.err_fd[0] == 11 && seen.err_fd[1] == 3);
}

static void builtin_opens_survive_without_child_requests(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  seen_t seen = {0};
  shell_act_report_t report;
  const char *s;
  s = ": >ok; false >>ok || true <bad";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        !seen.count && report.opens == 3 && report.status == 1 &&
        report.fixed_used == (SHELL_ACT_FIXED_FALSE | SHELL_ACT_FIXED_COLON));
  s = "set -e; : >bad; alpha";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        report.status == 1 && !seen.count && !report.fixed_used);
  s = "! true >bad && alpha";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 1 && !report.fixed_used);
  s = "x=A >file";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) !=
        SHELL_DEP_OK);
}

static void interleaved_actions_do_not_occupy_fields(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  seen_t seen = {0};
  shell_act_report_t report;
  const char *s;
  s = "alpha 3>log A 2>&3 B 3>&-";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 1 && seen.fields[0] == 2 && seen.err_fd[0] == 11 &&
        report.actions == 3);
  s = "f(){ alpha >\"$1\" \"$@\" 2>&1; }; f ok tail";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.fields[0] == 2 && seen.err_fd[0] == 11);
  s = "alpha 3>ok 2>&3- hi 1>&3";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        report.status == 1 && !seen.count && report.setup_failures == 1);
}

static void leading_opens_preserve_command_coordinates(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  seen_t seen = {0};
  shell_act_report_t report;
  const char *s;
  s = ">log alpha 2>&1";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.head[0] == 5 && seen.err_fd[0] == 11);
  s = "2>&1 >log alpha";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.head[0] == 10 && seen.err_fd[0] == 2 && seen.out_fd[0] == 11);
  s = ">bad alpha || beta";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 1 && seen.head[0] == 14);
  s = ">log";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) !=
            SHELL_DEP_OK &&
        !seen.count);
}

static void async_redirection_failure_is_a_wait_result(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  seen_t seen = {0};
  shell_act_report_t report;
  const char *s;
  e.fixed_jobs = true;
  s = "alpha >bad & wait \"$!\"";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        !seen.count && report.status == 1 && report.launches == 1 &&
        report.setup_failures == 1);
  s = "alpha >log & beta; wait";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 2 && seen.in_fd[0] > 10 && seen.in_fd[1] == 1 &&
        seen.out_fd[0] == 11 && seen.out_fd[1] == 2);
  s = "alpha &>>log";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 1 && !report.launches && seen.err_fd[0] == 11 &&
        seen.out_fd[0] == 11);
}

static void open_permissions_cover_displaced_destinations(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  sg_act_grant_t grant = {.root = {"/tmp", 4}, .operations = SG_ACT_WRITE};
  sg_act_rule_t rule = {.check_access = true,
                        .grants = &grant,
                        .grant_count = 1,
                        .cwd = {"/tmp", 4}};
  sg_act_result_t r;
  const char *s;
  s = ": >a 1>&2";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = ": >/private/a 1>&2";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.finding == SG_ACT_ACCESS &&
        r.open_serial == 1 && r.denied == SG_ACT_WRITE && !r.output_field);
  s = ": <>a";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.denied == SG_ACT_READ);
  s = ": >ok <bad";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.open_serial == 2 &&
        r.denied == SG_ACT_READ);
  s = ": >../x";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_UNKNOWN);
  s = ": >ok <bad";
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH && paths.witness.open_serial == 2);
}

static void workspace_reaches_function_and_failed_setup_opens(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  e.fixed_jobs = true;
  st_policy_t *p = shape("worker");
  sg_act_access_t access = {0};
  sg_act_form_t form = {.shape = p, .writes_known = true, .access = &access};
  sg_act_rule_t rule = {.forms = &form, .count = 1, .cwd = {"/work", 5}};
  sg_act_result_t r;
  const char *s;
  rule.workspace_outputs = true;
  sg_act_workspace_t space = {.launch = FIELD(0, 9), .root = {"/work", 5}};
  rule.workspaces = &space;
  rule.workspace_count = 1;
  s = "worker >x & wait";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "worker >/x & wait";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_UNKNOWN);
  space.launch.length = 10;
  s = "worker >/x & wait";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_WORKSPACE_ESCAPE && r.open_serial == 1);
  s = "f(){ : >/x; }; f & wait";
  space.launch = FIELD(15, 1);
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_WORKSPACE_ESCAPE && !r.report.requests);
  space.launch = FIELD(0, 12);
  rule.workspace_access = true;
  s = "worker </bad & wait";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_WORKSPACE_ESCAPE);
  st_policy_free(p);
}

static void disjointness_includes_caller_redirections(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  e.fixed_jobs = true;
  st_policy_t *p = shape("worker");
  sg_act_access_t access = {0};
  sg_act_form_t form = {.shape = p, .writes_known = true, .access = &access};
  sg_act_rule_t rule = {.forms = &form, .count = 1, .cwd = {"/work", 5}};
  sg_act_result_t r;
  const char *s;
  rule.disjoint_outputs = true;
  s = "worker >x & worker >/work/x & wait";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_OUTPUT_CONFLICT && r.open_serial == 2);
  s = "worker >x & wait; worker >x & wait";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.output_count == 1);
  s = "worker >x & worker >y & wait";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.output_count == 2);
  st_policy_t *other = shape("emit *");
  sg_act_form_t forms[] = {
      form, {.shape = other, .writes_known = true, .write_fields = 1}};
  rule.forms = forms;
  rule.count = 2;
  s = "emit x & worker >x & wait";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_OUTPUT_CONFLICT && r.open_serial == 1);
  s = "worker >x & emit x & wait";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_OUTPUT_CONFLICT && r.output_field == 1);
  st_policy_free(other);
  st_policy_free(p);
}

static void append_authority_is_not_general_write_access(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  sg_act_grant_t grant = {
      .root = {"/audit", 6}, .operations = SG_ACT_APPEND, .exact = true};
  sg_act_rule_t rule = {
      .check_access = true, .grants = &grant, .grant_count = 1};
  const char *s;
  sg_act_result_t r;
  s = ": >>/audit";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = ": &>>/audit";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = ": >|/audit";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_ACCESS && r.denied == SG_ACT_WRITE);
  s = ": <>/audit";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.denied == (SG_ACT_READ | SG_ACT_WRITE));
  grant.operations = SG_ACT_WRITE;
  s = ": >>/audit";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = ": >>/other";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.denied == SG_ACT_APPEND);
}

static void recovery_cannot_hide_a_failed_setup(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  sg_act_rule_t rule = {.require_setup = true};
  const char *s;
  sg_act_result_t r;
  s = ": <bad || true";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.finding == SG_ACT_SETUP &&
        r.site.start == 2 && !r.report.status);
  s = "true || : <bad";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = ": 2>&9; true";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_SETUP);
  e.io = NULL;
  s = "true";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_UNKNOWN);
}

static void redirection_can_invalidate_a_producer_before_launch(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  st_policy_t *a = shape("make *"), *b = shape("send *");
  sg_act_form_t forms[] = {{.shape = a, .flow_role = SG_ACT_PRODUCE, .key = 1},
                           {.shape = b, .flow_role = SG_ACT_CONSUME, .key = 1}};
  sg_act_flow_t flow = {
      .accepted = {{1}}, .keyed = true, .invalidate_outputs = true};
  sg_act_rule_t rule = {.flow = &flow, .forms = forms, .count = 2};
  const char *s;
  sg_act_result_t r;
  s = "make x; : >x <bad; send x";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_FLOW_MISSING);
  s = "make x; : >y; send x";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "make x; send x >>x";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_FLOW_MISSING);
  s = "make x; send x <x";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  st_policy_free(a);
  st_policy_free(b);
}

static void channel_contracts_require_explicit_final_capabilities(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  st_policy_t *p = shape("alpha");
  sg_act_channels_t channels = {0};
  sg_act_form_t form = {.shape = p, .channels = &channels};
  sg_act_rule_t rule = {
      .forms = &form, .count = 1, .check_channels = true, .cwd = {"/work", 5}};
  const char *s;
  sg_act_result_t r;
  channels.readable = 1;
  channels.writable = 6;
  channels.closed = 8;
  s = "alpha <a >b";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "alpha 3>&2";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_CHANNEL && r.fd == 3);
  s = "alpha 2>&0";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_CHANNEL && r.fd == 2);
  s = "alpha 0<&-";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_CHANNEL && !r.fd);
  sg_act_form_t both[] = {form, form};
  both[1].channels = NULL;
  rule.forms = both;
  rule.count = 2;
  s = "alpha";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_UNKNOWN);
  rule.count = 1;
  e.io = NULL;
  s = "alpha";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void inherited_authority_follows_copies(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  st_policy_t *p = shape("alpha");
  sg_act_channels_t channels = {0};
  sg_act_form_t form = {.shape = p, .channels = &channels};
  sg_act_rule_t rule = {
      .forms = &form, .count = 1, .check_channels = true, .cwd = {"/work", 5}};
  const char *s;
  sg_act_result_t r;
  io.read_mask |= 8;
  channels.forbidden_origins = 8;
  s = "alpha";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_CHANNEL && r.fd == 3);
  s = "alpha 0<&3 3<&-";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_CHANNEL && r.fd == 0);
  s = "alpha 3<a";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "alpha 3<&-";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  st_policy_free(p);
}

static void stdin_must_not_come_from_any_ambient_number(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  st_policy_t *p = shape("alpha");
  sg_act_channels_t channels = {0};
  sg_act_form_t form = {.shape = p, .channels = &channels};
  sg_act_rule_t rule = {
      .forms = &form, .count = 1, .check_channels = true, .cwd = {"/work", 5}};
  const char *s;
  sg_act_result_t r;
  channels.explicit_input = 1;
  e.fixed_jobs = true;
  io.read_mask |= 8;
  s = "alpha 0<&3";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_CHANNEL);
  s = "alpha 0<&-";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_CHANNEL);
  s = "alpha 3<a 0<&3";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "alpha & wait";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "alpha 0<&3 & wait";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_CHANNEL);
  st_policy_free(p);
}

static void worker_redirect_list_can_preserve_ambient_stdin(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  st_policy_t *p = shape("alpha");
  sg_act_channels_t channels = {0};
  sg_act_form_t form = {.shape = p, .channels = &channels};
  sg_act_rule_t rule = {
      .forms = &form, .count = 1, .check_channels = true, .cwd = {"/work", 5}};
  const char *s;
  sg_act_result_t r;
  e.fixed_jobs = true;
  channels.forbidden_origins = 1;
  s = "alpha 5<&0 3<a & wait";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_CHANNEL);
  s = "alpha 5<&0 0<&- & wait";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_CHANNEL && r.fd == 5);
  s = "alpha 0<&0 & wait";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_CHANNEL);
  s = "alpha 0>&0 & wait";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "alpha 3<&0 0<&3- & wait";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "alpha 3<&0 0<&3 & wait";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_CHANNEL);
  st_policy_free(p);
}

static void independent_open_is_not_a_duplicated_stream(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  st_policy_t *p = shape("alpha");
  sg_act_channels_t channels = {0};
  sg_act_form_t form = {.shape = p, .channels = &channels};
  sg_act_rule_t rule = {
      .forms = &form, .count = 1, .check_channels = true, .cwd = {"/work", 5}};
  const char *s;
  sg_act_result_t r;
  channels.separate = 6;
  s = "alpha &>file";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_CHANNEL && r.fd == 2);
  s = "alpha >file 2>file";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "alpha 2>&1 >file";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "alpha 3>&1 2>&3-";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_CHANNEL);
  s = "alpha 2>&-";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_CHANNEL);
  st_policy_free(p);
}

static void different_descriptions_can_target_the_same_name(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  st_policy_t *p = shape("alpha");
  sg_act_channels_t channels = {0};
  sg_act_form_t form = {.shape = p, .channels = &channels};
  sg_act_rule_t rule = {
      .forms = &form, .count = 1, .check_channels = true, .cwd = {"/work", 5}};
  const char *s;
  sg_act_result_t r;
  channels.distinct_files = 6;
  s = "alpha >log 2>/work/log";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_CHANNEL);
  s = "alpha >log 2>/work/errors";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "alpha >log 2>&1";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_CHANNEL);
  s = "alpha >log";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_CHANNEL);
  rule.cwd = (sg_effect_operand_bytes_t){0};
  s = "alpha >log 2>/work/log";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void mapped_file_channel_tracks_actual_key_after_shift(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  st_policy_t *p = shape("alpha *");
  sg_act_channels_t channels = {0};
  sg_act_form_t form = {.shape = p, .channels = &channels};
  sg_act_rule_t rule = {
      .forms = &form, .count = 1, .check_channels = true, .cwd = {"/work", 5}};
  const char *s;
  sg_act_result_t r;
  channels.same_key = 2;
  form.key = 1;
  s = "alpha log >/work/log";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "alpha log >log >elsewhere";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_CHANNEL);
  s = "f(){ shift; alpha \"$1\" >\"$1\"; }; f pre log";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "alpha log";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_CHANNEL);
  form.key = 0;
  s = "alpha log >log";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void helper_input_cannot_be_inferred_from_the_parent(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  st_policy_t *parent = shape("wrap * *"), *inner = shape("tool *");
  shell_act_candidate_t table[] = {{"/a/wrap", 7, 11}, {"/b/tool", 7, 22}};
  shell_act_search_t outer = {.candidates = table,
                              .count = 2,
                              .path = "/a",
                              .length = 2},
                     nested = outer;
  nested.path = "/b";
  e.search = &outer;
  sg_act_channels_t direct = {0}, child = {.explicit_input = 1};
  sg_act_form_t f = {.shape = inner, .channels = &child};
  sg_act_helper_t spec = {
      .field = 1, .forms = &f, .count = 1, .search = &nested};
  sg_act_form_t wrapper = {
      .shape = parent, .helper = &spec, .channels = &direct};
  sg_act_pair_t pair = {11, 22};
  sg_act_rule_t rule = {.forms = &wrapper,
                        .count = 1,
                        .pairs = &pair,
                        .pair_count = 1,
                        .check_channels = true,
                        .check_helpers = true};
  const char *s;
  sg_act_result_t r;
  s = "wrap tool x <file";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_UNKNOWN);
  spec.same_channels = true;
  s = "wrap tool x <file";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "wrap tool x";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_CHANNEL && r.helper == 22 && r.fd == 0);
  f.channels = NULL;
  s = "wrap tool x <file";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_UNKNOWN);
  st_policy_free(parent);
  st_policy_free(inner);
}

static void input_history_sees_displaced_and_prelaunch_truncation(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  st_policy_t *p = shape("alpha *");
  sg_act_channels_t channels = {0};
  sg_act_form_t form = {.shape = p, .channels = &channels};
  sg_act_rule_t rule = {
      .forms = &form, .count = 1, .check_channels = true, .cwd = {"/work", 5}};
  const char *s;
  sg_act_result_t r;
  sg_act_access_t access = {.reads = 1};
  form.access = &access;
  form.writes_known = true;
  channels.protect_reads = true;
  s = "alpha log >/work/log 1>&2";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_CLOBBER && r.open_serial == 1 &&
        r.output_field == 1);
  s = ": >log <bad; alpha log";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_CLOBBER);
  s = ": >>log; alpha log";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = ": >bad; alpha bad";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "false && : >log; alpha log";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  form.access = NULL;
  s = "alpha log";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void descriptor_input_tracks_overwritten_truncations(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  st_policy_t *p = shape("alpha");
  sg_act_channels_t channels = {0};
  sg_act_form_t form = {.shape = p, .channels = &channels};
  sg_act_rule_t rule = {
      .forms = &form, .count = 1, .check_channels = true, .cwd = {"/work", 5}};
  const char *s;
  sg_act_result_t r;
  channels.protect_inputs = 1;
  s = "alpha <log >log 1>&2";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_CLOBBER && r.open_serial == 2 && r.fd == 0);
  s = "alpha >log 3</work/log 0<&3 3<&-";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_CLOBBER && r.open_serial == 1);
  s = "alpha <log >>log";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "alpha";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_CHANNEL);
  rule.cwd = (sg_effect_operand_bytes_t){0};
  s = "alpha </other >log";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_UNKNOWN);
  channels.protect_inputs = 0;
  channels.separate = 6;
  s = "alpha >log";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  st_policy_free(p);
}

static bool both_open(const shell_act_open_t *q, void *opaque) {
  (void)q;
  (void)opaque;
  return true;
}
static void setup_choices_do_not_mint_unreached_raw_results(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  io.either = both_open;
  st_policy_t *p = shape("alpha");
  sg_act_form_t form = {.shape = p, .alternative = true, .other = 7};
  sg_act_rule_t rule = {.forms = &form, .count = 1};
  const char *s = "alpha >out";
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.routes == 3 && paths.normal[0] == 131 &&
        paths.min_requests == 0 && paths.max_requests == 1);
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_UNKNOWN);
  s = "alpha >out 2>err";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.routes == 4);
  rule.require_setup = true;
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_SETUP);
  st_policy_free(p);
}

static void open_budget_is_route_local_and_counts_attempts(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  sg_act_rule_t rule = {
      .bound_outputs = true, .output_limit = 1, .cwd = {"/work", 5}};
  const char *s;
  sg_act_result_t r;
  s = ": >a 2>>/work/a <b";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.output_keys == 1);
  s = ": >a; : >bad";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_OPEN_LIMIT && r.output_keys == 2 &&
        r.open_serial == 2);
  s = ": >bad 2>b";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.output_keys == 1);
  st_policy_t *p = shape("alpha");
  sg_act_form_t f = {.shape = p, .alternative = true, .other = 1};
  rule.forms = &f;
  rule.count = 1;
  s = "if alpha; then : >a; else : >b; fi";
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.routes == 2);
  s = "alpha && : >a; : >b";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_OPEN_LIMIT);
  st_policy_free(p);
}

static void helper_close_set_is_local_to_delegation(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  st_policy_t *parent = shape("wrap * *"), *inner = shape("tool *");
  shell_act_candidate_t table[] = {{"/a/wrap", 7, 11}, {"/b/tool", 7, 22}};
  shell_act_search_t outer = {.candidates = table,
                              .count = 2,
                              .path = "/a",
                              .length = 2},
                     nested = outer;
  nested.path = "/b";
  e.search = &outer;
  sg_act_channels_t direct = {0}, child = {.explicit_input = 1};
  sg_act_form_t f = {.shape = inner, .channels = &child};
  sg_act_helper_t spec = {
      .field = 1, .forms = &f, .count = 1, .search = &nested};
  sg_act_form_t wrapper = {
      .shape = parent, .helper = &spec, .channels = &direct};
  sg_act_pair_t pair = {11, 22};
  sg_act_rule_t rule = {.forms = &wrapper,
                        .count = 1,
                        .pairs = &pair,
                        .pair_count = 1,
                        .check_channels = true,
                        .check_helpers = true};
  const char *s;
  sg_act_result_t r;
  io.read_mask |= 8;
  direct.readable = 8;
  child = (sg_act_channels_t){.forbidden_origins = 8};
  spec.same_channels = true;
  spec.close_channels = 8;
  s = "wrap tool x";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "wrap tool x 4<&3";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_CHANNEL && r.fd == 4 && r.helper == 22);
  spec.close_channels = 24;
  s = "wrap tool x 4<&3";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  spec.same_channels = false;
  s = "wrap tool x";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_UNKNOWN);
  st_policy_free(parent);
  st_policy_free(inner);
}

static void declared_outputs_cannot_reuse_protected_input(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  st_policy_t *p = shape("alpha *");
  sg_act_channels_t channels = {0};
  sg_act_form_t form = {.shape = p, .channels = &channels};
  sg_act_rule_t rule = {
      .forms = &form, .count = 1, .check_channels = true, .cwd = {"/work", 5}};
  const char *s;
  sg_act_result_t r;
  channels.exclude_writes = 1;
  form.writes_known = true;
  form.write_fields = 1;
  s = "alpha /work/x 3<x 0<&3";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_CHANNEL && r.fd == 0 && r.output_field == 1);
  s = "alpha x <y";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "alpha x";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_CHANNEL);
  form.writes_known = false;
  form.write_fields = 0;
  s = "alpha x <y";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void append_obligation_cannot_be_vacuous(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  sg_act_required_open_t required = {.path = {"/work/a", 7},
                                     .mode = SHELL_ACT_APPEND};
  sg_act_rule_t rule = {.required_open = &required, .cwd = {"/work", 5}};
  const char *s;
  sg_act_result_t r;
  s = ": >>a";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.matched_opens == 1);
  s = ": >a";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_MISSING_OPEN);
  s = "true || : >>a";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_MISSING_OPEN);
  s = ": >>b";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_MISSING_OPEN);
  required.site = FIELD(2, 3);
  s = ": >>b; : >>a";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_MISSING_OPEN);
  io.either = both_open;
  s = ": >>a || true";
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_MISSING_OPEN &&
        !paths.witness.report.status);
  e.io = NULL;
  s = "true";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_UNKNOWN);
}

static void rightmost_failure_is_not_the_largest_byte(void) {
  unsigned char v[] = {255, 1, 7, 0};
  CHECK(!act_pipe_result(v, 4, false) && act_pipe_result(v, 4, true) == 7);
  for (unsigned i = 0; i < 256u; i++) {
    v[3] = (unsigned char)i;
    CHECK(act_pipe_result(v, 4, false) == i &&
          act_pipe_result(v, 4, true) == (i ? i : 7));
  }
  CHECK(!act_pipe_result((unsigned char[]){0, 0}, 2, true));
}

static void each_link_has_two_ends_and_one_connection(void) {
  shell_act_fds_t f;
  CHECK(act_fd_seed(1, 6, &f) == SHELL_DEP_OK);
  shell_act_fds_t g = f, h = f;
  act_pipe_bind(&f, 1, 0, 3);
  act_pipe_bind(&g, 1, 1, 3);
  act_pipe_bind(&h, 1, 2, 3);
  CHECK(f.slot[0].origin == 1 && h.slot[1].origin == 2 &&
        g.slot[2].origin == 3);
  CHECK(f.slot[1].link == g.slot[0].link &&
        f.slot[1].origin != g.slot[0].origin && f.slot[1].writable &&
        !f.slot[1].readable && g.slot[0].readable);
  CHECK(g.slot[1].link == h.slot[0].link && g.slot[1].link != g.slot[0].link);
  act_pipe_bind(&f, 2, 0, 3);
  CHECK(f.slot[1].link != g.slot[0].link);
}

static void pipe_alias_masks_follow_live_copies(void) {
  shell_act_fds_t f = {0};
  act_pipe_bind(&f, 1, 1, 3);
  CHECK(act_fd_dup(&f, 3, 1) && act_fd_move(&f, 4, 0));
  act_fd_close(&f, 1);
  CHECK(act_pipe_mask(&f, 1, true) == 16 && act_pipe_mask(&f, 2, false) == 8);
  CHECK(!act_pipe_mask(&f, 2, true) && !act_pipe_mask(&f, 0, false));
  act_fd_open(&f, 3, SHELL_ACT_APPEND, FIELD(0, 1), 1);
  CHECK(!act_pipe_mask(&f, 2, false));
}

static void pipe_outcome_keeps_raw_and_exposed_status(void) {
  act_pipe_run_t p = {.count = 3, .bytes = {7, 1, 0}};
  act_pipe_finish(&p);
  CHECK(p.masked && p.failures == 3 && !p.raw && !p.exposed);
  p.pipefail = true;
  act_pipe_finish(&p);
  CHECK(!p.masked && p.raw == 1 && p.exposed == 1);
  p.negated = true;
  act_pipe_finish(&p);
  CHECK(p.masked && p.raw == 1 && !p.exposed);
  p.bytes[0] = p.bytes[1] = 0;
  act_pipe_finish(&p);
  CHECK(!p.masked && !p.failures && p.exposed == 1);
}

static void pipeline_shape_must_have_only_independent_leaves(void) {
  act_program_t p = {.count = 3};
  p.ops[0].kind = ACT_PIPELINE;
  p.ops[0].end = 3;
  p.ops[1].kind = ACT_FIXED;
  p.ops[2].kind = ACT_REQUEST;
  CHECK(act_pipe_shape(&p, 1, 3) == SHELL_DEP_OK);
  p.ops[2].kind = ACT_CALL;
  CHECK(act_pipe_shape(&p, 1, 3) == SHELL_DEP_EUNMODELED);
  p.ops[2].kind = ACT_REQUEST;
  p.ops[2].background = true;
  CHECK(act_pipe_shape(&p, 1, 3) == SHELL_DEP_EUNMODELED);
  CHECK(act_pipe_shape(&p, 1, 2) == SHELL_DEP_EUNMODELED);
  CHECK(act_pipe_shape(&p, 1, 10) == SHELL_DEP_ETRUNC);
}

static void stage_setup_cannot_leak_to_siblings_or_parent(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  act_program_t p = {.source = "okbad", .io = &io, .count = 4};
  seen_t seen = {.status = {7, 1, 0}};
  shell_act_report_t report;
  p.ops[0] = (act_op_t){.kind = ACT_PIPELINE, .end = 4};
  for (unsigned i = 1; i < 4; i++)
    p.ops[i].kind = ACT_REQUEST;
  p.count = 5;
  p.ops[4].kind = ACT_REQUEST;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        !report.status && report.pipelines == 1 && report.stages == 3 &&
        seen.count == 4);
  CHECK(seen.in_fd[0] == 1 && seen.out_fd[0] > 10 && seen.in_fd[1] > 10 &&
        seen.out_fd[2] == 2 && seen.in_fd[3] == 1 && seen.out_fd[3] == 2);
  seen = (seen_t){0};
  p.ops[3].kind = ACT_ASSIGN;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_EUNMODELED &&
        !seen.count);
}

static void tested_lists_consume_the_aggregate_status(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  act_program_t p = {.source = "okbad", .io = &io, .count = 4};
  seen_t seen = {.status = {7, 1, 0}};
  shell_act_report_t report;
  p.ops[0] = (act_op_t){.kind = ACT_PIPELINE, .end = 4};
  for (unsigned i = 1; i < 4; i++)
    p.ops[i].kind = ACT_REQUEST;
  p.pipefail = true;
  p.errexit = true;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        report.status == 1 && report.aborted && seen.count == 3);
  p.count = 5;
  p.ops[4] = (act_op_t){.kind = ACT_REQUEST, .incoming = ACT_OR};
  seen = (seen_t){.status = {7, 0, 0, 0}};
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 4 && !report.aborted && !report.status);
  p.ops[0].negated = true;
  seen = (seen_t){.status = {7, 0, 0, 0}};
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 3 && !report.status);
  p.count = 4;
  seen = (seen_t){0};
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        !report.aborted && report.status == 1);
}

static void the_last_stage_inherits_the_list_context(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  act_program_t p = {.source = "okbad", .io = &io, .count = 4};
  seen_t seen = {.status = {7, 1, 0}};
  shell_act_report_t report;
  p.ops[0] = (act_op_t){.kind = ACT_PIPELINE, .end = 4};
  for (unsigned i = 1; i < 4; i++)
    p.ops[i].kind = ACT_REQUEST;
  p.errexit = true;
  seen.status[2] = 9;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 3 && report.aborted && report.status == 9);
  CHECK(seen.tested[0] && seen.tested[1] && !seen.tested[2] &&
        seen.stage[2] == 3 && seen.group[0] == 1);
  p.count = 5;
  p.ops[4].kind = ACT_REQUEST;
  p.ops[4].incoming = ACT_AND;
  seen = (seen_t){0};
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.tested[2] && !seen.group[3]);
}

static void setup_failure_is_a_stage_not_an_external_result(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  act_program_t p = {.source = "okbad", .io = &io, .count = 4};
  seen_t seen = {.status = {7, 1, 0}};
  shell_act_report_t report;
  p.ops[0] = (act_op_t){.kind = ACT_PIPELINE, .end = 4};
  for (unsigned i = 1; i < 4; i++)
    p.ops[i].kind = ACT_REQUEST;
  p.ops[2].actions = 1;
  p.redirect[0] =
      (act_redir_t){.mode = SHELL_ACT_INPUT, .target = {.bytes = FIELD(2, 3)}};
  seen.status[1] = 0;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        report.masked_pipelines == 1 && seen.count == 2 &&
        report.last_pipeline.setup_failed == 2 &&
        report.last_pipeline.requests[1] == 0 &&
        report.last_pipeline.requests[2] == 2 &&
        report.last_pipeline.bytes[1] == 1);
  p.pipefail = true;
  seen = (seen_t){0};
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        !report.masked_pipelines && report.status == 1);
}

static void pipe_both_copies_the_final_stdout(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  act_program_t p = {.source = "okbad", .io = &io, .count = 4};
  seen_t seen = {.status = {7, 1, 0}};
  shell_act_report_t report;
  p.ops[0] = (act_op_t){.kind = ACT_PIPELINE, .end = 4};
  for (unsigned i = 1; i < 4; i++)
    p.ops[i].kind = ACT_REQUEST;
  p.ops[1].pipe_both = true;
  p.ops[1].actions = 1;
  p.redirect[0] = (act_redir_t){
      .dst = 1, .mode = SHELL_ACT_TRUNCATE, .target = {.bytes = FIELD(0, 2)}};
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.err_fd[0] == 11 && seen.out_fd[0] == 11);
  p.redirect[0].kind = ACT_CLOSE;
  seen = (seen_t){0};
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        report.last_pipeline.setup_failed == 1 && seen.count == 2);
  p.ops[1].kind = ACT_FIXED;
  seen = (seen_t){0};
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        report.setup_failures == 1 && !report.fixed_used);
}

static void pipefail_is_read_at_each_reached_group(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  act_program_t p = {.source = "okbad", .io = &io, .count = 4};
  seen_t seen = {.status = {7, 1, 0}};
  shell_act_report_t report;
  p.ops[0] = (act_op_t){.kind = ACT_PIPELINE, .end = 4};
  for (unsigned i = 1; i < 4; i++)
    p.ops[i].kind = ACT_REQUEST;
  p.count = 5;
  p.entry = 0;
  p.ops[4] = p.ops[3];
  p.ops[1] = p.ops[0];
  p.ops[1].end = 5;
  p.ops[0] = (act_op_t){.kind = ACT_PIPE_OPTION, .value = 1};
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        report.status == 1 && report.last_pipeline.pipefail);
  p.ops[0].value = 0;
  p.pipefail = true;
  seen = (seen_t){.status = {2, 0, 0}};
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        !report.status && !report.last_pipeline.pipefail);
}

static void pipefail_query_can_drive_short_circuiting(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  act_program_t p = {.source = "okbad", .io = &io, .count = 4};
  seen_t seen = {.status = {7, 1, 0}};
  shell_act_report_t report;
  p.ops[0] = (act_op_t){.kind = ACT_PIPELINE, .end = 4};
  for (unsigned i = 1; i < 4; i++)
    p.ops[i].kind = ACT_REQUEST;
  p.ops[0] = (act_op_t){.kind = ACT_PIPE_QUERY};
  p.count = 2;
  p.ops[1].incoming = ACT_OR;
  p.errexit = true;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 1 && report.status == 7);
  seen = (seen_t){0};
  p.pipefail = true;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        !seen.count && !report.status);
  p.pipefail = false;
  p.ops[1].incoming = ACT_ALWAYS;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        report.aborted && report.status == 1 && !seen.count);
}

static void case_can_inspect_a_hidden_stage_without_stale_reuse(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  act_program_t p = {.source = "okbad", .io = &io, .count = 4};
  seen_t seen = {.status = {7, 1, 0}};
  shell_act_report_t report;
  p.ops[0] = (act_op_t){.kind = ACT_PIPELINE, .end = 4};
  for (unsigned i = 1; i < 4; i++)
    p.ops[i].kind = ACT_REQUEST;
  p.count = 7;
  p.ops[4] = (act_op_t){.kind = ACT_CASE, .end = 7, .stage_index = 1};
  p.ops[5] = (act_op_t){.kind = ACT_ARM, .head = FIELD(0, 2), .end = 7};
  p.ops[6].kind = ACT_REQUEST;
  p.source = "7)";
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 4);
  p.ops[4].stage_index = 2;
  seen = (seen_t){.status = {7, 1, 0}};
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.count == 3);
  p.entry = 4;
  seen = (seen_t){0};
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_EUNMODELED &&
        !seen.count);
}

static void relative_stage_selection_uses_the_group_width(void) {
  shell_act_pipeline_t r = {.count = 3, .bytes = {11, 12, 13}};
  unsigned char byte = 0;
  CHECK(act_pipe_scalar(&r, -1, false, &byte) == SHELL_DEP_OK && byte == 13);
  CHECK(act_pipe_scalar(&r, -3, false, &byte) == SHELL_DEP_OK && byte == 11);
  CHECK(act_pipe_scalar(&r, -4, false, &byte) == SHELL_DEP_EUNMODELED &&
        byte == 11);
  CHECK(act_pipe_scalar(&r, INT32_MIN, false, &byte) == SHELL_DEP_EUNMODELED);
  CHECK(act_pipe_scalar(&r, 0, true, &byte) == SHELL_DEP_OK && byte == 3);
  CHECK(act_pipe_scalar(&r, 0, false, &byte) == SHELL_DEP_OK && byte == 11);
}

static void single_pipe_and_logical_or_are_distinct(void) {
  bool both = false;
  unsigned next;
  CHECK(act_pipe_link("|& \n b", 0, 6, &both, &next) && both && next == 5);
  CHECK(act_pipe_link("| b", 0, 3, &both, &next) && !both && next == 2);
  CHECK(!act_pipe_link("|| b", 0, 4, &both, &next));
  CHECK(!act_pipe_link("|\n", 0, 2, &both, &next));
  CHECK(!act_pipe_link("| ;x", 0, 4, &both, &next));
}

static void stage_group_owns_the_outer_connector(void) {
  act_program_t p = {.count = 3};
  p.ops[1].site = FIELD(4, 2);
  p.ops[2].site = FIELD(10, 3);
  p.ops[1].pipe_both = true;
  CHECK(act_pipe_group(&p, 1, ACT_OR, true) == SHELL_DEP_OK && p.count == 4 &&
        p.ops[1].end == 4 && p.ops[1].site.length == 9 && p.ops[1].negated &&
        p.ops[1].incoming == ACT_OR);
  CHECK(p.ops[2].incoming == ACT_ALWAYS && p.ops[2].pipe_both &&
        p.ops[3].site.start == 10);
  p.count = ACT_OPS;
  CHECK(act_pipe_group(&p, ACT_OPS - 2, ACT_AND, false) == SHELL_DEP_ETRUNC);
}

static void pipeline_syntax_is_opt_in_and_all_or_unknown(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  seen_t seen = {0};
  shell_act_report_t report;
  e.foreground_pipes = true;
  const char *s;
  s = "alpha | beta | gamma";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 3 && report.pipelines == 1 &&
        report.last_pipeline.count == 3);
  s = "false && alpha | beta || gamma";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 1 && !report.pipelines);
  s = "alpha >ok |& beta";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.err_fd[0] == 11 && seen.out_fd[0] == 11);
  s = "! false | true && beta";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        !seen.count && report.status == 1);
  s = "alpha | beta & wait";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) !=
            SHELL_DEP_OK &&
        !seen.count);
  s = "a(){ true; }; alpha | a";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) !=
            SHELL_DEP_OK &&
        !seen.count);
  s = "alpha |";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) !=
            SHELL_DEP_OK &&
        !seen.count);
  e.foreground_pipes = false;
  s = "alpha | beta";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) !=
            SHELL_DEP_OK &&
        !seen.count);
}

static void pipefail_can_change_between_two_groups(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  seen_t seen = {0};
  shell_act_report_t report;
  e.foreground_pipes = true;
  const char *s;
  s = "set -o pipefail; false | true || alpha; set +o pipefail; false | true "
      "&& beta";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 2 && report.pipelines == 2 &&
        report.masked_pipelines == 1 && !report.status);
  s = "false && set -o pipefail; false | true";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        !report.status && report.masked_pipelines == 1);
  s = "set -e; set -o pipefail; false | true; beta";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        !seen.count && report.status == 1 && report.aborted);
  e.foreground_pipes = false;
  s = "set -o pipefail";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) !=
        SHELL_DEP_OK);
}

static void option_guards_observe_reached_pipefail_writes(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  seen_t seen = {0};
  shell_act_report_t report;
  e.foreground_pipes = true;
  const char *s;
  s = "shopt -qo pipefail || alpha; set -o pipefail; shopt -qo pipefail && "
      "beta";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 2 && !report.status);
  s = "set -e; ! shopt -qo pipefail && alpha";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 1 && !report.status);
  s = "shopt -qo pipefail extra";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) !=
        SHELL_DEP_OK);
}

static void direct_stage_cases_refuse_stale_arrays(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  seen_t seen = {0};
  shell_act_report_t report;
  e.foreground_pipes = true;
  const char *s;
  e.case_dispatch = true;
  s = "false | true; case \"${PIPESTATUS[0]}\" in 1) alpha ;; esac";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 1 && report.masked_pipelines == 1);
  s = "! false | true; case ${PIPESTATUS[1]} in 0) alpha ;; esac";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 1);
  s = "false | true; true; case \"${PIPESTATUS[0]}\" in 1) alpha ;; esac";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) !=
            SHELL_DEP_OK &&
        !seen.count);
  s = "false | true; case \"${PIPESTATUS[2]}\" in 0) alpha ;; esac";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) !=
            SHELL_DEP_OK &&
        !seen.count);
}

static void stage_count_and_tail_dispatch_follow_actual_width(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  seen_t seen = {0};
  shell_act_report_t report;
  e.foreground_pipes = true;
  const char *s;
  e.case_dispatch = true;
  s = "false | false | true; case \"${PIPESTATUS[-2]}\" in 1) alpha ;; esac";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 1);
  s = "false | true; case \"${#PIPESTATUS[@]}\" in 2) alpha ;; esac";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 1);
  s = "false | true; case \"${PIPESTATUS[-3]}\" in 0) alpha ;; esac";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) !=
            SHELL_DEP_OK &&
        !seen.count);
}

static void function_local_options_do_not_change_caller_pipefail(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  seen_t seen = {0};
  shell_act_report_t report;
  e.foreground_pipes = true;
  const char *s;
  s = "f(){ local -; set -o pipefail; false | true; }; f || alpha; false | "
      "true && beta";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 2 && report.pipelines == 2 &&
        report.masked_pipelines == 1);
  s = "f(){ set -o pipefail; }; f; false | true";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        report.status == 1 && report.last_pipeline.pipefail);
  s = "f(){ local -; set +o pipefail; return 7; }; set -o pipefail; f; false | "
      "true";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        report.status == 1 && report.last_pipeline.pipefail);
}

static void case_stage_producer_is_not_the_pipeline_tail(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  seen_t seen = {0};
  shell_act_report_t report;
  e.foreground_pipes = true;
  const char *s;
  e.case_dispatch = true;
  s = "alpha | beta; case \"${PIPESTATUS[0]}\" in 0) gamma ;; esac";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 3 && seen.stage_source[2] == 1 && !seen.producer[2]);
  s = "alpha <bad | beta; case \"${PIPESTATUS[0]}\" in 1) gamma ;; esac";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 2 && !seen.stage_source[1]);
  s = "alpha | beta; case \"${PIPESTATUS[-1]}\" in 0) gamma ;; esac";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.stage_source[2] == 2);
}

static void endpoint_masks_distinguish_closed_displaced_and_duplicated(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  seen_t seen = {0};
  shell_act_report_t report;
  e.foreground_pipes = true;
  const char *s;
  s = "alpha 3>&1 >log | beta 4<&0 |& true";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        report.last_pipeline.writers[0] == 8 &&
        report.last_pipeline.readers[1] == 17 &&
        report.last_pipeline.writers[1] == 6 &&
        report.last_pipeline.readers[2] == 1);
  s = "true >log | beta <bad";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        !report.last_pipeline.writers[0] && !report.last_pipeline.readers[1] &&
        report.last_pipeline.setup_failed == 2);
  s = "false 2>&1 | true";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        report.last_pipeline.writers[0] == 6);
}

static void stage_callbacks_are_not_a_sequential_proof(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  e.foreground_pipes = true;
  st_policy_t *a = shape("alpha"), *b = shape("beta"), *c = shape("gamma");
  sg_act_form_t f[] = {{.shape = a, .raw = 7}, {.shape = b}, {.shape = c}};
  sg_act_pipeline_rule_t pipes = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .pipeline = &pipes};
  const char *s;
  sg_act_result_t r;
  s = "alpha | beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && !r.report.status);
  rule.pipeline = NULL;
  s = "alpha | beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_UNKNOWN);
  s = "false && alpha | beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  rule.pipeline = &pipes;
  f[0].role = SG_ACT_PREPARE;
  f[1].role = SG_ACT_USE;
  rule.prepared = true;
  s = "alpha | beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_UNKNOWN);
  f[0].role = f[1].role = SG_ACT_OTHER;
  f[0].alternative = true;
  f[0].other = 0;
  s = "alpha | beta";
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_UNKNOWN);
  pipes.independent = true;
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.routes == 2);
  st_policy_free(a);
  st_policy_free(b);
  st_policy_free(c);
}

static void a_late_option_change_cannot_authorize_an_earlier_pipe(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  e.foreground_pipes = true;
  st_policy_t *a = shape("alpha"), *b = shape("beta"), *c = shape("gamma");
  sg_act_form_t f[] = {{.shape = a, .raw = 7}, {.shape = b}, {.shape = c}};
  sg_act_pipeline_rule_t pipes = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .pipeline = &pipes};
  const char *s;
  sg_act_result_t r;
  f[0].raw = 0;
  pipes.require_pipefail = true;
  s = "alpha | beta; set -o pipefail";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PIPE_OPTION && r.pipeline_id == 1);
  s = "set -o pipefail; alpha | beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "set -o pipefail; alpha | beta; set +o pipefail; alpha | beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PIPE_OPTION && r.pipeline_id == 2);
  s = "true || alpha | beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  st_policy_free(a);
  st_policy_free(b);
  st_policy_free(c);
}

static void masked_failure_is_checked_at_group_completion(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  e.foreground_pipes = true;
  st_policy_t *a = shape("alpha"), *b = shape("beta"), *c = shape("gamma");
  sg_act_form_t f[] = {{.shape = a, .raw = 7}, {.shape = b}, {.shape = c}};
  sg_act_pipeline_rule_t pipes = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .pipeline = &pipes};
  const char *s;
  sg_act_result_t r;
  pipes.no_mask = true;
  s = "alpha | beta; false";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PIPE_MASK && r.member == 1 && r.prior_status == 7);
  s = "set -o pipefail; alpha | beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.report.status == 7);
  s = "set -o pipefail; ! alpha | beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PIPE_MASK);
  s = "alpha <bad | beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PIPE_MASK && r.prior_status == 1);
  s = "true | false";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  st_policy_free(a);
  st_policy_free(b);
  st_policy_free(c);
}

static void rightmost_error_does_not_preserve_a_different_byte(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  e.foreground_pipes = true;
  st_policy_t *a = shape("alpha"), *b = shape("beta"), *c = shape("gamma");
  sg_act_form_t f[] = {{.shape = a, .raw = 7}, {.shape = b}, {.shape = c}};
  sg_act_pipeline_rule_t pipes = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .pipeline = &pipes};
  const char *s;
  sg_act_result_t r;
  pipes.preserve = 1;
  e.pipefail = true;
  f[1].raw = 9;
  s = "alpha | beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PIPE_BYTE && r.member == 1 && r.prior_status == 7 &&
        r.report.status == 9);
  f[1].raw = 0;
  s = "alpha | beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  pipes.preserve = 3;
  s = "alpha | beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_UNKNOWN);
  st_policy_free(a);
  st_policy_free(b);
  st_policy_free(c);
}

static void wire_proofs_require_both_standard_ends(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  e.foreground_pipes = true;
  st_policy_t *a = shape("alpha"), *b = shape("beta"), *c = shape("gamma");
  sg_act_form_t f[] = {{.shape = a, .raw = 7}, {.shape = b}, {.shape = c}};
  sg_act_pipeline_rule_t pipes = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .pipeline = &pipes};
  const char *s;
  sg_act_result_t r;
  pipes.wired = true;
  s = "alpha | beta | gamma";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "alpha | beta >out | gamma";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PIPE_WIRING && r.member == 2);
  s = "alpha | beta <ok";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PIPE_WIRING);
  s = "alpha 3>&1 >log | beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PIPE_WIRING);
  s = "alpha | beta <bad";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PIPE_WIRING);
  st_policy_free(a);
  st_policy_free(b);
  st_policy_free(c);
}

static void stderr_merges_and_extra_endpoints_have_distinct_witnesses(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  e.foreground_pipes = true;
  st_policy_t *a = shape("alpha"), *b = shape("beta"), *c = shape("gamma");
  sg_act_form_t f[] = {{.shape = a, .raw = 7}, {.shape = b}, {.shape = c}};
  sg_act_pipeline_rule_t pipes = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .pipeline = &pipes};
  const char *s;
  sg_act_result_t r;
  pipes.no_diagnostics = true;
  s = "alpha |& beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PIPE_DIAGNOSTIC && r.fd == 2);
  s = "alpha 2>log | beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "alpha 2>&1 >log | beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PIPE_DIAGNOSTIC);
  s = "alpha | beta <ok";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  pipes.unique_ends = true;
  s = "alpha 3>&1 | beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PIPE_ALIAS && r.member == 1 && r.fd == 3);
  s = "alpha | beta 5<&0";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PIPE_ALIAS && r.member == 2 && r.fd == 5);
  st_policy_free(a);
  st_policy_free(b);
  st_policy_free(c);
}

static void fetched_output_requires_a_real_reader_route(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  e.foreground_pipes = true;
  st_policy_t *a = shape("alpha"), *b = shape("beta"), *c = shape("gamma");
  sg_act_form_t f[] = {{.shape = a, .raw = 7}, {.shape = b}, {.shape = c}};
  sg_act_pipeline_rule_t pipes = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .pipeline = &pipes};
  const char *s;
  sg_act_result_t r;
  sg_act_stream_t out = {.emits = 1}, in = {.reject = 1}, empty = {0};
  f[0].stream = &out;
  f[1].stream = &in;
  f[2].stream = &empty;
  pipes.check_streams = true;
  s = "alpha | beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PIPE_FLOW && r.member == 2 &&
        r.stream_classes == 1);
  s = "alpha >log | beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "alpha | beta <ok";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "alpha | gamma | beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  f[2].stream = NULL;
  s = "alpha | gamma";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_UNKNOWN);
  st_policy_free(a);
  st_policy_free(b);
  st_policy_free(c);
}

static void supplier_is_required_not_merely_unforbidden(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  e.foreground_pipes = true;
  st_policy_t *a = shape("alpha"), *b = shape("beta"), *c = shape("gamma");
  sg_act_form_t f[] = {{.shape = a, .raw = 7}, {.shape = b}, {.shape = c}};
  sg_act_pipeline_rule_t pipes = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .pipeline = &pipes};
  const char *s;
  sg_act_result_t r;
  sg_act_stream_t out = {.emits = 1}, in = {.reject = 1}, empty = {0};
  f[0].stream = &out;
  f[1].stream = &in;
  f[2].stream = &empty;
  pipes.check_streams = true;
  in.reject = 0;
  in.require = 1;
  s = "alpha | beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "gamma | beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PIPE_SUPPLIER);
  s = "alpha <bad | beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PIPE_SUPPLIER);
  s = "alpha | beta <ok";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PIPE_SUPPLIER);
  s = "beta | alpha";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PIPE_SUPPLIER && r.member == 1);
  out.output_fd = 4;
  in.input_fd = 5;
  s = "alpha 3>&1 >ok | beta 4<&0 <ok";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  st_policy_free(a);
  st_policy_free(b);
  st_policy_free(c);
}

static void preview_reader_needs_a_cancellable_peer(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  e.foreground_pipes = true;
  st_policy_t *a = shape("alpha"), *b = shape("beta"), *c = shape("gamma");
  sg_act_form_t f[] = {{.shape = a, .raw = 7}, {.shape = b}, {.shape = c}};
  sg_act_pipeline_rule_t pipes = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .pipeline = &pipes};
  const char *s;
  sg_act_result_t r;
  sg_act_stream_t out = {.emits = 1}, in = {.reject = 1}, empty = {0};
  f[0].stream = &out;
  f[1].stream = &in;
  f[2].stream = &empty;
  pipes.check_streams = true;
  in.reject = 0;
  in.early_close = true;
  s = "alpha | beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PIPE_CANCEL && r.member == 2);
  s = "alpha | beta <ok";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  out.cancellable = true;
  s = "alpha | beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "alpha | gamma | beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PIPE_CANCEL);
  s = "alpha >ok | beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PIPE_CANCEL);
  st_policy_free(a);
  st_policy_free(b);
  st_policy_free(c);
}

static void only_declared_passthrough_relays_flow_classes(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  e.foreground_pipes = true;
  st_policy_t *a = shape("alpha"), *b = shape("beta"), *c = shape("gamma");
  sg_act_form_t f[] = {{.shape = a, .raw = 7}, {.shape = b}, {.shape = c}};
  sg_act_pipeline_rule_t pipes = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .pipeline = &pipes};
  const char *s;
  sg_act_result_t r;
  sg_act_stream_t out = {.emits = 1}, in = {.reject = 1}, empty = {0};
  f[0].stream = &out;
  f[1].stream = &in;
  f[2].stream = &empty;
  pipes.check_streams = true;
  empty.forward = 1;
  s = "alpha | gamma | beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PIPE_FLOW && r.member == 3);
  s = "alpha | gamma <ok | beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "alpha | gamma | gamma | beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PIPE_FLOW && r.member == 4);
  empty.forward = 2;
  s = "alpha | gamma | beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  in.require = 1;
  in.reject = 0;
  s = "alpha | gamma | beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PIPE_SUPPLIER);
  st_policy_free(a);
  st_policy_free(b);
  st_policy_free(c);
}

static void collation_keys_are_actual_link_operands(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  e.foreground_pipes = true;
  st_policy_t *a = shape("alpha *"), *b = shape("beta *"), *c = shape("gamma");
  sg_act_form_t f[] = {{.shape = a, .raw = 7}, {.shape = b}, {.shape = c}};
  sg_act_pipeline_rule_t pipes = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .pipeline = &pipes};
  const char *s;
  sg_act_result_t r;
  sg_act_stream_t out = {.emits = 1}, in = {.reject = 1}, empty = {0};
  f[0].stream = &out;
  f[1].stream = &in;
  f[2].stream = &empty;
  pipes.check_streams = true;
  in.reject = 0;
  in.match_key = true;
  f[0].key = f[1].key = 1;
  s = "alpha C | beta C";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "alpha C | beta B";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PIPE_KEY);
  s = "alpha C >log | beta B";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "f(){ alpha \"$1\" | beta \"$2\"; }; f AA AA";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  f[1].key = 0;
  s = "alpha C | beta C";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_UNKNOWN);
  st_policy_free(a);
  st_policy_free(b);
  st_policy_free(c);
}

static void stream_settings_do_not_bleed_across_siblings(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  e.foreground_pipes = true;
  st_policy_t *a = shape("alpha"), *b = shape("beta"), *c = shape("gamma");
  sg_act_form_t f[] = {{.shape = a, .raw = 7}, {.shape = b}, {.shape = c}};
  sg_act_pipeline_rule_t pipes = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .pipeline = &pipes};
  const char *s;
  sg_act_result_t r;
  sg_act_stream_t out = {.emits = 1}, in = {.reject = 1}, empty = {0};
  f[0].stream = &out;
  f[1].stream = &in;
  f[2].stream = &empty;
  pipes.check_streams = true;
  in.reject = 0;
  in.match_key = true;
  out.environment_key = in.environment_key =
      (sg_effect_operand_bytes_t){"MODE", 4};
  shell_act_initial_t init = {.name = FIELD(0, 4), .absent = true};
  e.initial = &init;
  e.initial_count = 1;
  e.bank_size = 64;
  char buf[64] = "MODE=C alpha | MODE=B beta";
  s = buf;
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PIPE_KEY);
  strcpy(buf, "MODE=C alpha | MODE=C beta");
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  strcpy(buf, "MODE=C alpha | beta");
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_UNKNOWN);
  strcpy(buf, "MODE='' alpha | MODE='' beta");
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  st_policy_free(a);
  st_policy_free(b);
  st_policy_free(c);
}

static void equal_stage_marginals_can_have_different_success_routes(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  e.foreground_pipes = true;
  st_policy_t *a = shape("alpha"), *b = shape("beta"), *c = shape("gamma");
  sg_act_form_t f[] = {{.shape = a, .raw = 7}, {.shape = b}, {.shape = c}};
  sg_act_pipeline_rule_t pipes = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .pipeline = &pipes};
  const char *s;
  sg_act_result_t r;
  e.pipefail = true;
  f[0].alternative = true;
  f[0].other = 0;
  f[1].alternative = true;
  f[1].other = 9;
  unsigned char matrix[] = {7, 0, 0, 9};
  sg_act_joint_t joint = {.bytes = matrix, .rows = 2, .width = 2};
  pipes.joint = &joint;
  (void)r;
  sg_act_paths_t paths;
  s = "alpha | beta && gamma";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.routes == 2 && paths.max_requests == 2 &&
        paths.normal[0] == 640);
  matrix[1] = 9;
  matrix[3] = 0;
  s = "alpha | beta && gamma";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.routes == 2 && paths.max_requests == 3 &&
        paths.normal[0] == 513);
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_UNKNOWN);
  matrix[2] = 8;
  s = "alpha | beta";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_UNKNOWN && !paths.complete);
  joint.rows = 1;
  s = "alpha | beta";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.routes == 1 && paths.normal[0] == 512);
  st_policy_free(a);
  st_policy_free(b);
  st_policy_free(c);
}

static void joint_tables_belong_to_one_source_owner(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  e.foreground_pipes = true;
  st_policy_t *a = shape("alpha"), *b = shape("beta"), *c = shape("gamma");
  sg_act_form_t f[] = {{.shape = a, .raw = 7}, {.shape = b}, {.shape = c}};
  sg_act_pipeline_rule_t pipes = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .pipeline = &pipes};
  const char *s;
  sg_act_result_t r;
  e.pipefail = true;
  f[0].alternative = true;
  f[0].other = 0;
  f[1].alternative = true;
  f[1].other = 9;
  unsigned char matrix[] = {7, 0, 0, 9};
  sg_act_joint_t joint = {.bytes = matrix, .rows = 2, .width = 2};
  pipes.joint = &joint;
  (void)r;
  sg_act_paths_t paths;
  sg_act_joint_t tables[] = {
      {.site = FIELD(0, 12), .bytes = matrix, .rows = 1, .width = 2},
      {.site = FIELD(14, 12), .bytes = matrix + 2, .rows = 1, .width = 2}};
  pipes.joint = NULL;
  pipes.tables = tables;
  pipes.table_count = 2;
  s = "alpha | beta; alpha | beta";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.routes == 1 && paths.normal[0] == 512);
  tables[1].site.start = 0;
  s = "alpha | beta; alpha | beta";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_UNKNOWN);
  pipes.table_count = 1;
  s = "alpha | beta; alpha | beta";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_UNKNOWN);
  s = "alpha | beta && alpha | beta";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.normal[0] == 128);
  st_policy_free(a);
  st_policy_free(b);
  st_policy_free(c);
}

static void constant_stages_constrain_every_declared_tuple(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  e.foreground_pipes = true;
  st_policy_t *a = shape("alpha"), *b = shape("beta"), *c = shape("gamma");
  sg_act_form_t f[] = {{.shape = a, .raw = 7}, {.shape = b}, {.shape = c}};
  sg_act_pipeline_rule_t pipes = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .pipeline = &pipes};
  const char *s;
  sg_act_result_t r;
  e.pipefail = true;
  f[0].alternative = true;
  f[0].other = 0;
  f[1].alternative = true;
  f[1].other = 9;
  unsigned char matrix[] = {7, 0, 0, 9};
  sg_act_joint_t joint = {.bytes = matrix, .rows = 2, .width = 2};
  pipes.joint = &joint;
  (void)r;
  sg_act_paths_t paths;
  s = "alpha | false";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_UNKNOWN);
  matrix[1] = matrix[3] = 1;
  s = "alpha | false";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.routes == 2 && paths.normal[0] == 2);
  s = "alpha <bad | false";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_UNKNOWN);
  matrix[3] = 0;
  s = "alpha | false";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_UNKNOWN);
  st_policy_free(a);
  st_policy_free(b);
  st_policy_free(c);
}

static void equal_bytes_from_a_tail_or_aggregate_are_not_stage_credit(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  e.foreground_pipes = true;
  st_policy_t *a = shape("alpha"), *b = shape("beta"), *c = shape("gamma");
  sg_act_form_t f[] = {{.shape = a, .raw = 7}, {.shape = b}, {.shape = c}};
  sg_act_pipeline_rule_t pipes = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .pipeline = &pipes};
  const char *s;
  sg_act_result_t r;
  e.case_dispatch = true;
  sg_effect_operand_bytes_t subject = {"7", 1};
  sg_act_handler_t handler = {.subjects = &subject, .count = 1, .member = 1};
  f[2].handler = &handler;
  rule.check_handlers = true;
  f[1].raw = 7;
  s = "alpha | beta; case \"${PIPESTATUS[0]}\" in 7) gamma ;; esac";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.handlers == 1);
  s = "alpha | beta; case \"${PIPESTATUS[1]}\" in 7) gamma ;; esac";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_HANDLER);
  s = "alpha | beta; case $? in 7) gamma ;; esac";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_HANDLER);
  subject.data = "1";
  s = "alpha <bad | beta; case \"${PIPESTATUS[0]}\" in 1) gamma ;; esac";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_HANDLER);
  st_policy_free(a);
  st_policy_free(b);
  st_policy_free(c);
}

static void recovery_payload_uses_the_original_stage_not_the_last_group(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  e.foreground_pipes = true;
  st_policy_t *a = shape("alpha *"), *b = shape("beta"), *c = shape("gamma *");
  sg_act_form_t f[] = {{.shape = a, .raw = 7}, {.shape = b}, {.shape = c}};
  sg_act_pipeline_rule_t pipes = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .pipeline = &pipes};
  const char *s;
  sg_act_result_t r;
  e.case_dispatch = true;
  sg_effect_operand_bytes_t subject = {"7", 1};
  sg_act_handler_t handler = {.subjects = &subject, .count = 1, .member = 1};
  f[2].handler = &handler;
  rule.check_handlers = true;
  handler.producer_key = true;
  f[0].key = f[2].key = 1;
  s = "alpha x | beta; case \"${PIPESTATUS[0]}\" in 7) gamma x ;; esac";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "alpha x | beta; case \"${PIPESTATUS[0]}\" in 7) gamma y ;; esac";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_HANDLER);
  s = "alpha x | beta; case \"${PIPESTATUS[0]}\" in 7) alpha y | beta; gamma x "
      ";; esac";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  f[0].key = 0;
  s = "alpha x | beta; case \"${PIPESTATUS[0]}\" in 7) gamma x ;; esac";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_UNKNOWN);
  st_policy_free(a);
  st_policy_free(b);
  st_policy_free(c);
}

static void failure_partition_requires_a_real_handler_per_group(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  e.foreground_pipes = true;
  st_policy_t *a = shape("alpha"), *b = shape("beta"), *c = shape("gamma");
  sg_act_form_t f[] = {{.shape = a, .raw = 7}, {.shape = b}, {.shape = c}};
  sg_act_pipeline_rule_t pipes = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .pipeline = &pipes};
  const char *s;
  sg_act_result_t r;
  e.case_dispatch = true;
  sg_effect_operand_bytes_t subject = {"7", 1};
  sg_act_handler_t handler = {.subjects = &subject, .count = 1, .member = 1};
  f[2].handler = &handler;
  rule.check_handlers = true;
  pipes.handle_member = 1;
  pipes.handle_bytes.bits[0] = 128;
  s = "alpha | beta; case \"${PIPESTATUS[0]}\" in 7) gamma ;; esac";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "alpha | beta; case \"${PIPESTATUS[0]}\" in 7) ;; esac";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PIPE_PENDING && r.member == 1 &&
        r.pipeline_id == 1);
  s = "alpha | beta; alpha | beta; case \"${PIPESTATUS[0]}\" in 7) gamma ;; "
      "esac";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PIPE_PENDING && r.pipeline_id == 1);
  s = "set -e; set -o pipefail; alpha | beta; gamma";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PIPE_PENDING && r.report.aborted);
  f[0].raw = 0;
  s = "alpha | beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  st_policy_free(a);
  st_policy_free(b);
  st_policy_free(c);
}

static void pipeline_members_are_concurrent_even_on_raw_failure(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  e.foreground_pipes = true;
  st_policy_t *a = shape("alpha *"), *b = shape("beta *"), *c = shape("gamma");
  sg_act_form_t f[] = {{.shape = a, .raw = 7}, {.shape = b}, {.shape = c}};
  sg_act_pipeline_rule_t pipes = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .pipeline = &pipes};
  const char *s;
  sg_act_result_t r;
  pipes.disjoint_writes = true;
  rule.cwd = (sg_effect_operand_bytes_t){"/work", 5};
  f[0].writes_known = f[1].writes_known = true;
  f[0].write_fields = f[1].write_fields = 1;
  s = "alpha x | beta /work/x";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PIPE_CONFLICT && r.member == 2 &&
        r.other_member == 1 && r.output_field == 1);
  s = "alpha x | beta y; alpha y | beta x";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "alpha x | beta ../x";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_UNKNOWN);
  f[1].writes_known = false;
  f[1].write_fields = 0;
  s = "alpha x | beta x";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_UNKNOWN);
  st_policy_free(a);
  st_policy_free(b);
  st_policy_free(c);
}

static void prelaunch_outputs_are_not_lost_on_setup_failure(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  e.foreground_pipes = true;
  st_policy_t *a = shape("alpha *"), *b = shape("beta *"), *c = shape("gamma");
  sg_act_form_t f[] = {{.shape = a, .raw = 7}, {.shape = b}, {.shape = c}};
  sg_act_pipeline_rule_t pipes = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .pipeline = &pipes};
  const char *s;
  sg_act_result_t r;
  pipes.disjoint_writes = true;
  rule.cwd = (sg_effect_operand_bytes_t){"/work", 5};
  f[0].writes_known = f[1].writes_known = true;
  f[0].write_fields = f[1].write_fields = 1;
  s = "alpha x | beta y >x";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PIPE_CONFLICT && r.open_serial == 1);
  s = "alpha y >x <bad | beta x";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PIPE_CONFLICT && r.output_field == 1 &&
        r.report.requests == 1);
  s = "true >x 1>&2 | beta x";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PIPE_CONFLICT);
  s = "alpha x >x | beta y; : >y";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  st_policy_free(a);
  st_policy_free(b);
  st_policy_free(c);
}

static void shared_reads_do_not_erase_a_later_write_conflict(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  e.foreground_pipes = true;
  st_policy_t *a = shape("alpha *"), *b = shape("beta *"), *c = shape("gamma");
  sg_act_form_t f[] = {{.shape = a, .raw = 7}, {.shape = b}, {.shape = c}};
  sg_act_pipeline_rule_t pipes = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .pipeline = &pipes};
  const char *s;
  sg_act_result_t r;
  pipes.disjoint_writes = true;
  rule.cwd = (sg_effect_operand_bytes_t){"/work", 5};
  f[0].writes_known = f[1].writes_known = true;
  f[0].write_fields = f[1].write_fields = 1;
  sg_act_access_t reads = {.reads = 1}, mutation = {.removals = 1};
  f[0].write_fields = f[1].write_fields = 0;
  f[0].access = f[1].access = &reads;
  pipes.exclusive_access = true;
  s = "alpha x | beta x";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "alpha x | beta x >x";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PIPE_CONFLICT && r.member == 2 &&
        r.other_member == 1);
  s = "alpha y >/work/x | beta x";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PIPE_CONFLICT && r.output_field == 1);
  f[1].access = &mutation;
  s = "alpha x | beta x";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PIPE_CONFLICT);
  s = "alpha x | beta y";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "alpha x | alpha x | beta x";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PIPE_CONFLICT && r.member == 3);
  f[1].access = NULL;
  s = "alpha x | beta y";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_UNKNOWN);
  st_policy_free(a);
  st_policy_free(b);
  st_policy_free(c);
}

static void complete_paths_report_intermediate_group_outcomes(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  e.foreground_pipes = true;
  st_policy_t *a = shape("alpha"), *b = shape("beta"), *c = shape("gamma");
  sg_act_form_t f[] = {{.shape = a, .raw = 7}, {.shape = b}, {.shape = c}};
  sg_act_pipeline_rule_t pipes = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .pipeline = &pipes};
  const char *s;
  sg_act_result_t r;
  e.pipefail = true;
  f[0].alternative = true;
  f[0].other = 0;
  f[1].alternative = true;
  f[1].other = 9;
  unsigned char matrix[] = {7, 0, 0, 9};
  sg_act_joint_t joint = {.bytes = matrix, .rows = 2, .width = 2};
  pipes.joint = &joint;
  (void)r;
  sg_act_paths_t paths;
  pipes.joint = NULL;
  pipes.independent = true;
  e.pipefail = false;
  s = "alpha | beta; true";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.routes == 4 && paths.normal[0] == 1 &&
        paths.pipeline_raw.bits[0] == 513 && paths.min_pipelines == 1 &&
        paths.max_masked == 1 && !paths.min_masked);
  s = "alpha && ! beta | alpha";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.min_pipelines == 0 &&
        paths.max_pipelines == 1 && paths.pipeline_exposed.bits[0] == 3);
  pipes.no_mask = true;
  s = "alpha | beta";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(!paths.complete && paths.status == SG_EFFECT_MATCH &&
        !paths.pipeline_raw.bits[0] && !paths.pipeline_exposed.bits[0]);
  st_policy_free(a);
  st_policy_free(b);
  st_policy_free(c);
}

static void absence_uses_name_identity_not_spelling_position(void) {
  const char *s = "XYYXval";
  shell_act_initial_t seed = {.name = FIELD(0, 1), .absent = true};
  act_jobs_t jobs = {.initial = &seed, .initial_count = 1};
  act_word_t ref = {.role = ACT_NAMED, .bytes = FIELD(3, 1)};
  bool present = true;
  CHECK(act_presence(&jobs, s, ref, (shell_act_args_t){0}, false, &present) ==
            SHELL_DEP_OK &&
        !present);
  ref.bytes = FIELD(1, 1);
  CHECK(act_presence(&jobs, s, ref, (shell_act_args_t){0}, false, &present) ==
        SHELL_DEP_EUNMODELED);
  CHECK(act_store(&jobs, s,
                  (act_binding_t){.name = FIELD(3, 1), .value = FIELD(4, 3)}) ==
        SHELL_DEP_OK);
  ref.bytes = FIELD(0, 1);
  CHECK(act_presence(&jobs, s, ref, (shell_act_args_t){0}, true, &present) ==
            SHELL_DEP_OK &&
        present);
}

static void positional_presence_respects_empty_and_missing(void) {
  shell_source_span_t fields[] = {FIELD(0, 0), FIELD(0, 1)};
  act_jobs_t jobs = {0};
  act_word_t ref = {.role = ACT_INDEX, .index = 1};
  shell_act_args_t args = {fields, 2};
  bool p;
  CHECK(act_presence(&jobs, "A", ref, args, false, &p) == SHELL_DEP_OK && p);
  CHECK(act_presence(&jobs, "A", ref, args, true, &p) == SHELL_DEP_OK && !p);
  ref.index = 2;
  CHECK(act_presence(&jobs, "A", ref, args, true, &p) == SHELL_DEP_OK && p);
  args.count = 1;
  CHECK(act_presence(&jobs, "A", ref, args, false, &p) == SHELL_DEP_OK && !p);
  ref.index = 0;
  CHECK(act_presence(&jobs, "A", ref, args, false, &p) == SHELL_DEP_EUNMODELED);
}

static void empty_value_and_literal_default_have_distinct_owners(void) {
  act_jobs_t jobs = {0};
  shell_source_span_t field = FIELD(0, 0);
  shell_act_args_t args = {&field, 1};
  act_word_t w = {.role = ACT_CHOICE, .index = 1, .fallback = FIELD(0, 4)},
             result;
  CHECK(act_choose(&jobs, "safe", w, args, &result) == SHELL_DEP_OK &&
        result.role == ACT_INDEX);
  w.nonempty = true;
  CHECK(act_choose(&jobs, "safe", w, args, &result) == SHELL_DEP_OK &&
        result.role == ACT_LITERAL && result.bytes.length == 4);
  w.index = 2;
  w.nonempty = false;
  CHECK(act_choose(&jobs, "safe", w, args, &result) == SHELL_DEP_OK &&
        result.role == ACT_LITERAL);
}

static void unused_alternate_has_an_empty_not_missing_result(void) {
  act_jobs_t jobs = {0};
  act_word_t w = {.role = ACT_CHOICE,
                  .index = 1,
                  .alternate = true,
                  .fallback = FIELD(1, 3)},
             result;
  CHECK(act_choose(&jobs, "Xyes", w, (shell_act_args_t){0}, &result) ==
            SHELL_DEP_OK &&
        result.role == ACT_LITERAL && !result.bytes.length &&
        result.bytes.start == 1);
  shell_source_span_t field = FIELD(0, 0);
  shell_act_args_t args = {&field, 1};
  CHECK(act_choose(&jobs, "Xyes", w, args, &result) == SHELL_DEP_OK &&
        result.bytes.length == 3);
  w.nonempty = true;
  CHECK(act_choose(&jobs, "Xyes", w, args, &result) == SHELL_DEP_OK &&
        !result.bytes.length);
}

static void inactive_unknown_fallback_is_not_an_obligation(void) {
  act_jobs_t jobs = {0};
  shell_source_span_t field = FIELD(1, 1);
  shell_act_args_t args = {&field, 1};
  act_word_t w = {.role = ACT_CHOICE,
                  .index = 1,
                  .fallback = FIELD(0, 1),
                  .other = ACT_NAMED},
             out;
  CHECK(act_choose(&jobs, "Xv", w, args, &out) == SHELL_DEP_OK &&
        out.role == ACT_INDEX);
  w.alternate = true;
  CHECK(act_choose(&jobs, "Xv", w, args, &out) == SHELL_DEP_EUNMODELED);
  CHECK(act_store(&jobs, "Xv",
                  (act_binding_t){.name = FIELD(0, 1), .value = field}) ==
        SHELL_DEP_OK);
  CHECK(act_choose(&jobs, "Xv", w, args, &out) == SHELL_DEP_OK &&
        out.role == ACT_NAMED);
  w.other = ACT_INDEX;
  w.other_index = 2;
  CHECK(act_choose(&jobs, "Xv", w, args, &out) == SHELL_DEP_OK &&
        out.role == ACT_LITERAL && !out.bytes.length);
}

static void mixed_default_fields_preserve_vector_boundaries(void) {
  act_jobs_t jobs = {0};
  act_word_t w[] = {{.role = ACT_CHOICE, .index = 2, .fallback = FIELD(0, 1)},
                    {.role = ACT_VECTOR, .index = 1},
                    {.role = ACT_CHOICE,
                     .index = 1,
                     .alternate = true,
                     .other = ACT_NAMED,
                     .fallback = FIELD(0, 1)}};
  act_values_t values = {.count = 8};
  shell_source_span_t a = FIELD(1, 0);
  shell_act_args_t args = {&a, 1};
  CHECK(act_expand_bound(&jobs, "X", w, 3, args, NULL, &values) ==
            SHELL_DEP_EUNMODELED &&
        values.count == 8);
  CHECK(act_store(&jobs, "X",
                  (act_binding_t){.name = FIELD(0, 1), .value = FIELD(0, 1)}) ==
        SHELL_DEP_OK);
  CHECK(act_expand_bound(&jobs, "X", w, 3, args, NULL, &values) ==
            SHELL_DEP_OK &&
        values.count == 3 && !values.fields[1].length &&
        values.fields[2].length == 1);
}

static void fallback_selection_cannot_borrow_a_glob(void) {
  act_jobs_t jobs = {0};
  act_frame_t frame = {0};
  frame.trace.count = 1;
  frame.trace.events[0] =
      (shell_act_glob_t){.count = 1, .matches = 1, .pattern = FIELD(0, 1)};
  shell_source_span_t a = FIELD(1, 1);
  shell_act_args_t args = {&a, 1};
  act_globs_t g;
  act_word_t w = {.role = ACT_CHOICE, .index = 1, .fallback = FIELD(2, 1)};
  CHECK(act_glob_args("*xa", &jobs, &w, 1, args, NULL, NULL, 0, &frame, &g) ==
            SHELL_DEP_OK &&
        g.used == 1);
  w.alternate = true;
  CHECK(act_glob_args("*xa", &jobs, &w, 1, args, NULL, NULL, 0, &frame, &g) ==
            SHELL_DEP_OK &&
        !g.used && g.values.fields[0].start == 2);
  w.other = ACT_NAMED;
  CHECK(act_store(&jobs, "*xa",
                  (act_binding_t){.name = FIELD(2, 1),
                                  .value = a,
                                  .origin = frame.trace.events[0]}) ==
        SHELL_DEP_OK);
  CHECK(act_glob_args("*xa", &jobs, &w, 1, args, NULL, NULL, 0, &frame, &g) ==
            SHELL_DEP_OK &&
        g.used == 1 && g.values.fields[0].start == 1);
}

static void assignment_selection_reads_the_old_destination(void) {
  act_program_t p = {.source = "Xoldnew", .count = 3};
  p.ops[0] = (act_op_t){.kind = ACT_ASSIGN, .head = FIELD(0, 1)};
  p.words[0].bytes = FIELD(1, 3);
  p.ops[1] = p.ops[0];
  p.ops[1].words = 1;
  p.words[1] = (act_word_t){
      .role = ACT_CHOICE, .bytes = FIELD(0, 1), .fallback = FIELD(4, 3)};
  p.ops[2] = (act_op_t){.kind = ACT_REQUEST, .words = 2, .count = 1};
  p.words[2] = (act_word_t){.role = ACT_NAMED, .bytes = FIELD(0, 1)};
  seen_t seen = {0};
  shell_act_report_t report;
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.arg[0] == 1);
  p.words[1].alternate = true;
  seen = (seen_t){0};
  CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
        seen.arg[0] == 4);
}

static void redirect_choice_uses_the_caller_not_the_fallback_spelling(void) {
  act_jobs_t jobs = {0};
  shell_source_span_t value = FIELD(3, 2), result;
  act_word_t w = {.role = ACT_CHOICE,
                  .index = 1,
                  .nonempty = true,
                  .fallback = FIELD(0, 3)};
  CHECK(act_fd_target(&jobs, "badok", w, (shell_act_args_t){&value, 1},
                      &result) == SHELL_DEP_OK &&
        result.start == 3);
  value.length = 0;
  CHECK(act_fd_target(&jobs, "badok", w, (shell_act_args_t){&value, 1},
                      &result) == SHELL_DEP_OK &&
        result.start == 0 && result.length == 3);
  w.index = 0;
  w.bytes = FIELD(3, 2);
  CHECK(act_fd_target(&jobs, "badok", w, (shell_act_args_t){0}, &result) ==
        SHELL_DEP_EUNMODELED);
}

static void choice_decoder_excludes_effectful_or_composite_words(void) {
  act_word_t w;
  const char *s = "\"\x24{NAME:-two words}\"";
  CHECK(act_choice_decode(s, FIELD(0, strlen(s)), &w) && w.nonempty &&
        !w.alternate && w.fallback.length == 9 && w.bytes.length == 4);
  s = "\"\x24{12+}\"";
  CHECK(act_choice_decode(s, FIELD(0, strlen(s)), &w) && w.alternate &&
        w.index == 12 && !w.fallback.length);
  const char *bad[] = {"\"\x24{X:=v}\"",      "\"\x24{0:-v}\"",
                       "\"\x24{X:-$(x)}\"",   "\"\x24{X+v}\"x",
                       "\"\x24{RANDOM:-v}\"", "\"\x24{X:?no}\""};
  for (unsigned i = 0; i < 6; i++)
    CHECK(!act_choice_decode(bad[i], FIELD(0, strlen(bad[i])), &w));
}

static void nested_reference_syntax_keeps_parameter_boundaries(void) {
  act_word_t w;
  const char *s = "\"\x24{X:-$Y}\"";
  CHECK(act_choice_decode(s, FIELD(0, strlen(s)), &w) && w.other == ACT_NAMED &&
        w.fallback.length == 1);
  s = "\"\x24{1:+\x24{12}}\"";
  CHECK(act_choice_decode(s, FIELD(0, strlen(s)), &w) && w.other == ACT_INDEX &&
        w.other_index == 12);
  s = "\"\x24{X:-$12}\"";
  CHECK(!act_choice_decode(s, FIELD(0, strlen(s)), &w));
  s = "\"\x24{X:-\x24{Y:-a}}\"";
  CHECK(!act_choice_decode(s, FIELD(0, strlen(s)), &w));
}

static void quoted_choices_supply_only_the_reached_argument(void) {
  shell_act_entry_t e = clean;
  e.parameter_choices = true;
  seen_t seen = {0};
  shell_act_report_t report;
  const char *s;
  s = "X=good; alpha \"${X:-$Y}\"";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 1 && seen.arg[0] == 2);
  s = "f(){ alpha \"${1:-safe}\"; }; f; f val";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 2 && seen.arg[0] != seen.arg[1]);
  s = "X=; alpha \"${X:-$Y}\"";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) !=
            SHELL_DEP_OK &&
        !seen.count);
  s = "alpha \"${1:-two words}\"";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.fields[0] == 1);
  e.parameter_choices = false;
  s = "alpha \"${1:-fallback}\"";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) !=
            SHELL_DEP_OK &&
        !seen.count);
}

static void choice_stores_restore_outer_values(void) {
  shell_act_entry_t e = clean;
  e.parameter_choices = true;
  seen_t seen = {0};
  shell_act_report_t report;
  const char *s;
  s = "f(){ local X=\"${1:-inner}\"; alpha \"$X\"; }; X=outer; f; beta \"$X\"";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 2 && seen.arg[0] != seen.arg[1]);
  s = "X=; export Y=\"${X:-word}\"; alpha \"$Y\"";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 1 && seen.arg[0] == 19);
  s = "X=ok; X=\"${X:+$X}\"; alpha \"$X\"";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.arg[0] == 2);
}

static void loop_choices_are_resolved_once_per_owner(void) {
  shell_act_entry_t e = clean;
  e.parameter_choices = true;
  seen_t seen = {0};
  shell_act_report_t report;
  const char *s;
  e.extended_loops = true;
  s = "X=one; for item in \"${X:-a}\" \"${X:+$X}\"; do X=two; alpha \"$item\"; "
      "done";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 2 && seen.arg[0] == 2 && seen.arg[1] == 2);
  s = "f(){ for x in \"${1:-safe}\" \"${2:-$1}\"; do shift; alpha \"$x\"; "
      "done; }; f aa bb";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 2 && seen.arg[0] != seen.arg[1]);
  s = "X=; for item in \"${X:+never}\"; do alpha \"$item\"; done";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 1 && seen.fields[0] == 1);
}

static void case_choice_is_not_recomputed_after_a_write(void) {
  shell_act_entry_t e = clean;
  e.parameter_choices = true;
  seen_t seen = {0};
  shell_act_report_t report;
  const char *s;
  e.case_dispatch = true;
  s = "X=; case \"${X:-a}\" in a) X=b ;;& a) alpha ;; b) beta ;; esac";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 1 && report.arms == 2);
  s = "case \"${1:+yes}\" in \"\") alpha ;; esac";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 1);
  s = "case \"${X:-a}\" in a) alpha ;; esac";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) !=
            SHELL_DEP_OK &&
        !seen.count);
}

static void conditional_open_preserves_failed_prefix_semantics(void) {
  shell_act_entry_t e = clean;
  e.parameter_choices = true;
  seen_t seen = {0};
  shell_act_report_t report;
  const char *s;
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  e.io = &io;
  s = "X=; alpha >ok <\"${X:-bad}\" || beta";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 1 && report.opens == 2 && report.setup_failures == 1);
  s = "f(){ alpha >\"${1:-$X}\"; }; f ok";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 1 && seen.out_fd[0] == 11);
  s = "alpha <bad >\"${X:-unknown}\"";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        report.opens == 1 && !seen.count && report.status == 1);
  e.parameter_choices = false;
  s = "alpha >\"${1:-ok}\"";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) !=
        SHELL_DEP_OK);
}

static void shift_defaults_do_not_consume_on_failure(void) {
  shell_act_entry_t e = clean;
  e.parameter_choices = true;
  seen_t seen = {0};
  shell_act_report_t report;
  const char *s;
  e.extended_loops = true;
  s = "f(){ shift \"${1:-1}\"; alpha \"$@\"; }; f \"\" hi; f 2 hi";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 2 && seen.fields[0] == 1 && !seen.fields[1]);
  s = "f(){ shift \"${1:-1}\" || alpha \"$@\"; }; f 3 hi";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.fields[0] == 2);
  s = "f(){ shift \"${1:-x}\"; }; f";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) !=
        SHELL_DEP_OK);
}

static void conditional_transfer_reaches_the_intended_loop(void) {
  shell_act_entry_t e = clean;
  e.parameter_choices = true;
  seen_t seen = {0};
  shell_act_report_t report;
  const char *s;
  e.extended_loops = true;
  s = "N=; for x in a b; do for y in c d; do alpha; break \"${N:-2}\"; done; "
      "beta; done";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 1);
  s = "N=2; for x in a b; do for y in c d; do alpha; continue \"${N:-1}\"; "
      "done; beta; done";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 2);
  s = "N=; for x in a; do break \"${N:-0}\"; done";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) !=
        SHELL_DEP_OK);
}

static void explicit_unset_creates_a_real_absence_witness(void) {
  shell_act_entry_t e = clean;
  e.parameter_choices = true;
  seen_t seen = {0};
  shell_act_report_t report;
  const char *s;
  s = "unset -v X; alpha \"${X:-safe}\"";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 1);
  s = "f(){ unset -v X; }; f; alpha \"${X+bad}\"";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.fields[0] == 1);
  s = "false && unset -v X; alpha \"${X:-safe}\"";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) !=
            SHELL_DEP_OK &&
        !seen.count);
  s = "unset -v X; X=yes; alpha \"${X:-safe}\"";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.arg[0] == 14);
}

static void mark_lookup_separates_equal_bytes_and_partial_ranges(void) {
  sg_act_mark_t marks[] = {
      {FIELD(1, 2), 1}, {FIELD(4, 1), 2}, {FIELD(8, 3), 4}};
  sg_act_data_t data = {.marks = marks, .count = 3};
  CHECK(sg_act_classes(&data, FIELD(0, 3)) == 1 &&
        sg_act_classes(&data, FIELD(5, 3)) == 0);
  CHECK(sg_act_classes(&data, FIELD(2, 7)) == 7 &&
        sg_act_classes(&data, FIELD(4, 1)) == 2);
  CHECK(sg_act_classes(&data, FIELD(12, 5)) == 0);
}

static void empty_origin_is_not_a_neighboring_nonempty_label(void) {
  sg_act_mark_t marks[] = {
      {FIELD(0, 2), 1}, {FIELD(2, 0), 2}, {FIELD(3, 2), 4}};
  sg_act_data_t d = {.marks = marks, .count = 3};
  CHECK(sg_act_marks_check(&d, 5) == SHELL_DEP_OK &&
        sg_act_classes(&d, FIELD(2, 0)) == 2);
  CHECK(!sg_act_classes(&d, FIELD(1, 0)) &&
        sg_act_classes(&d, FIELD(0, 5)) == 5);
  marks[1].span.start = 1;
  CHECK(sg_act_marks_check(&d, 5) == SHELL_DEP_EUNMODELED);
  marks[1].span.start = 2;
  CHECK(sg_act_marks_check(&d, 4) == SHELL_DEP_EUNMODELED);
  marks[1].span.start = 3;
  CHECK(sg_act_marks_check(&d, 5) == SHELL_DEP_EUNMODELED);
}

static void omitted_globs_do_not_mark_the_next_field(void) {
  sg_act_mark_t marks[] = {
      {FIELD(0, 1), 1}, {FIELD(3, 1), 2}, {FIELD(7, 1), 4}};
  sg_act_data_t d = {.marks = marks, .count = 3, .include_patterns = true};
  shell_source_span_t fields[] = {FIELD(3, 1), FIELD(5, 1), FIELD(7, 1)};
  shell_act_glob_t event = {.pattern = FIELD(0, 1), .first = 0, .count = 2};
  shell_act_request_t r = {.command = FIELD(9, 1),
                           .args = {fields, 3},
                           .globs = &event,
                           .glob_count = 1};
  sg_act_projection_t v;
  sg_act_project(&d, &r, &v);
  CHECK(v.fields[0] == 3 && v.fields[1] == 1 && v.fields[2] == 4 && !v.head);
  event.count = 0;
  sg_act_project(&d, &r, &v);
  CHECK(v.fields[0] == 2 && !v.fields[1] && v.fields[2] == 4);
}

static void equal_literal_cannot_inherit_a_secret_label(void) {
  shell_act_entry_t e = clean;
  e.parameter_choices = true;
  e.extended_loops = true;
  st_policy_t *p = shape("send *");
  sg_act_mark_t mark = {FIELD(2, 3), 1};
  sg_act_data_t data = {.marks = &mark, .count = 1};
  sg_act_data_form_t spec = {.deny_argv = 1};
  sg_act_form_t f = {.shape = p, .data = &spec};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .data = &data};
  const char *s;
  sg_act_result_t r;
  s = "X=key; Y=\"$X\"; send \"$Y\"";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_ARGV && r.data_field == 1 && r.classes == 1 &&
        r.origin.start == 2);
  s = "X=key; X=key; send \"$X\"";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "X=key; Y=; send \"${Y:-$X}\"";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_ARGV);
  s = "X=key; Y=ok; send \"${Y:-$X}\"";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  mark.span = FIELD(50, 5);
  s = "send x";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void code_sinks_use_actual_fields_after_shift(void) {
  shell_act_entry_t e = clean;
  e.parameter_choices = true;
  e.extended_loops = true;
  st_policy_t *p = shape("send * *");
  sg_act_mark_t mark = {FIELD(2, 3), 1};
  sg_act_data_t data = {.marks = &mark, .count = 1};
  sg_act_data_form_t spec = {.deny_argv = 1};
  sg_act_form_t f = {.shape = p, .data = &spec};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .data = &data};
  const char *s;
  sg_act_result_t r;
  spec.deny_argv = 0;
  spec.deny_code = 1;
  spec.code_fields = 2;
  s = "X=key; send \"$X\" data";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "X=key; send data \"$X\"";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_CODE && r.data_field == 2);
  s = "f(){ shift; send \"$@\"; }; f skip data key";
  mark.span = FIELD(strlen(s) - 3, 3);
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_CODE && r.data_field == 2);
  spec.deny_head = 1;
  mark.span = FIELD(0, 4);
  s = "send x y";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_HEAD && !r.data_field);
  spec.code_fields = 4;
  s = "send x y";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void delegated_data_uses_child_coordinates(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  st_policy_t *parent = shape("wrap * *"), *inner = shape("tool *");
  shell_act_candidate_t table[] = {{"/a/wrap", 7, 11}, {"/b/tool", 7, 22}};
  shell_act_search_t outer = {.candidates = table,
                              .count = 2,
                              .path = "/a",
                              .length = 2},
                     nested = outer;
  nested.path = "/b";
  e.search = &outer;
  sg_act_channels_t direct = {0}, child = {.explicit_input = 1};
  sg_act_form_t f = {.shape = inner, .channels = &child};
  sg_act_helper_t spec = {
      .field = 1, .forms = &f, .count = 1, .search = &nested};
  sg_act_form_t wrapper = {
      .shape = parent, .helper = &spec, .channels = &direct};
  sg_act_pair_t pair = {11, 22};
  sg_act_rule_t rule = {.forms = &wrapper,
                        .count = 1,
                        .pairs = &pair,
                        .pair_count = 1,
                        .check_channels = true,
                        .check_helpers = true};
  const char *s;
  sg_act_result_t r;
  sg_act_mark_t mark = {FIELD(10, 3), 1};
  sg_act_data_t data = {.marks = &mark, .count = 1};
  sg_act_data_form_t outer_data = {0}, inner_data = {.deny_head = 1,
                                                     .deny_code = 1,
                                                     .code_fields = 1};
  wrapper.data = &outer_data;
  f.data = &inner_data;
  rule.data = &data;
  rule.check_channels = false;
  s = "wrap tool key";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_CODE && r.helper == 22 && r.data_field == 1);
  mark.span = FIELD(5, 4);
  s = "wrap tool key";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_HEAD && r.helper == 22 && !r.data_field);
  f.data = NULL;
  s = "wrap tool key";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_UNKNOWN);
  st_policy_free(parent);
  st_policy_free(inner);
}

static void role_scan_does_not_promote_consumed_delimiters(void) {
  sg_act_values_t map = {0};
  sg_act_option_t options[] = {{.word = {"-o", 2}, .values = &map},
                               {.word = {"-v", 2}}};
  sg_act_settings_t cfg = {
      .options = options, .option_count = 2, .stop = {"--", 2}};
  shell_source_span_t fields[] = {FIELD(0, 2), FIELD(3, 2), FIELD(6, 2),
                                  FIELD(9, 1)};
  shell_act_request_t r = {.source = "-o -- -v x", .args = {fields, 4}};
  sg_act_scan_t positions;
  uint32_t bad;
  CHECK(sg_act_settings_project(&r, &cfg, &bad, NULL, &positions) ==
            SHELL_DEP_OK &&
        positions.controls == 5 && positions.operands == 8);
  r.args.fields++;
  r.args.count--;
  CHECK(sg_act_settings_project(&r, &cfg, &bad, NULL, &positions) ==
            SHELL_DEP_OK &&
        positions.controls == 1 && positions.operands == 6);
}

static void only_active_switches_are_control_sinks(void) {
  shell_act_entry_t e = clean;
  e.parameter_choices = true;
  e.extended_loops = true;
  st_policy_t *p = shape("send * *");
  sg_act_mark_t mark = {FIELD(2, 3), 1};
  sg_act_data_t data = {.marks = &mark, .count = 1};
  sg_act_data_form_t spec = {.deny_argv = 1};
  sg_act_form_t f = {.shape = p, .data = &spec};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .data = &data};
  const char *s;
  sg_act_result_t r;
  sg_act_values_t values = {0};
  sg_act_option_t opts[] = {
      {.word = {"-v", 2}},
      {.word = {"-c", 2}, .values = &values},
      {.word = {"--run", 5}, .values = &values, .equals = true}};
  sg_act_settings_t settings = {
      .options = opts, .option_count = 3, .stop = {"--", 2}, .cluster = true};
  f.settings = &settings;
  spec.deny_argv = 0;
  sg_act_roles_t roles = {0};
  spec.roles = &roles;
  roles.deny_control = 1;
  mark.span = FIELD(8, 2);
  s = "send -c -v";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "send -- -v";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "send ok -v";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_CONTROL && r.data_field == 2);
  s = "send ok --";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_CONTROL);
  settings.stop_at_data = true;
  s = "send ok -v";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  settings.require_on = 1;
  settings.defaults.mask = 1;
  rule.check_settings = true;
  s = "send ok -v";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_SETTINGS);
  st_policy_free(p);
}

static void code_option_values_follow_the_real_grammar(void) {
  shell_act_entry_t e = clean;
  e.parameter_choices = true;
  e.extended_loops = true;
  st_policy_t *p = shape("send * *");
  sg_act_mark_t mark = {FIELD(2, 3), 1};
  sg_act_data_t data = {.marks = &mark, .count = 1};
  sg_act_data_form_t spec = {.deny_argv = 1};
  sg_act_form_t f = {.shape = p, .data = &spec};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .data = &data};
  const char *s;
  sg_act_result_t r;
  sg_act_values_t values = {0};
  sg_act_option_t opts[] = {
      {.word = {"-v", 2}},
      {.word = {"-c", 2}, .values = &values},
      {.word = {"--run", 5}, .values = &values, .equals = true}};
  sg_act_settings_t settings = {
      .options = opts, .option_count = 3, .stop = {"--", 2}, .cluster = true};
  f.settings = &settings;
  spec.deny_argv = 0;
  sg_act_roles_t roles = {0};
  spec.roles = &roles;
  opts[1].code_value = true;
  spec.deny_code = 1;
  mark.span = FIELD(8, 2);
  s = "send -c -v";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_CODE && r.origin.start == 8);
  s = "send -- -v";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "send -v -v";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "send -v -c";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void attached_code_is_not_the_switch_spelling(void) {
  shell_act_entry_t e = clean;
  e.parameter_choices = true;
  e.extended_loops = true;
  st_policy_t *p = shape("send * *");
  sg_act_mark_t mark = {FIELD(2, 3), 1};
  sg_act_data_t data = {.marks = &mark, .count = 1};
  sg_act_data_form_t spec = {.deny_argv = 1};
  sg_act_form_t f = {.shape = p, .data = &spec};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .data = &data};
  const char *s;
  sg_act_result_t r;
  sg_act_values_t values = {0};
  sg_act_option_t opts[] = {
      {.word = {"-v", 2}},
      {.word = {"-c", 2}, .values = &values},
      {.word = {"--run", 5}, .values = &values, .equals = true}};
  sg_act_settings_t settings = {
      .options = opts, .option_count = 3, .stop = {"--", 2}, .cluster = true};
  f.settings = &settings;
  spec.deny_argv = 0;
  sg_act_roles_t roles = {0};
  spec.roles = &roles;
  opts[1].code_value = opts[2].code_value = true;
  spec.deny_code = 1;
  roles.deny_control = 1;
  mark.span = FIELD(12, 3);
  s = "send \"--run=key\" x";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_CODE && r.origin.start == 12 &&
        r.origin.length == 3);
  mark.span = FIELD(6, 5);
  s = "send \"--run=key\" x";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_CONTROL && r.origin.length == 6);
  mark.span = FIELD(8, 3);
  s = "send -vckey x";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_CODE && r.origin.length == 3);
  opts[1].code_value = false;
  s = "send -vckey x";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  st_policy_free(p);
}

static void code_position_resets_across_transfer_segments(void) {
  shell_act_entry_t e = clean;
  e.parameter_choices = true;
  e.extended_loops = true;
  st_policy_t *p = shape("send * * * * *");
  sg_act_mark_t mark = {FIELD(2, 3), 1};
  sg_act_data_t data = {.marks = &mark, .count = 1};
  sg_act_data_form_t spec = {.deny_argv = 1};
  sg_act_form_t f = {.shape = p, .data = &spec};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .data = &data};
  const char *s;
  sg_act_result_t r;
  sg_act_values_t values = {0};
  sg_act_option_t opts[] = {
      {.word = {"-v", 2}},
      {.word = {"-c", 2}, .values = &values},
      {.word = {"--run", 5}, .values = &values, .equals = true}};
  sg_act_settings_t settings = {
      .options = opts, .option_count = 3, .stop = {"--", 2}, .cluster = true};
  f.settings = &settings;
  spec.deny_argv = 0;
  sg_act_roles_t roles = {0};
  spec.roles = &roles;
  settings.segment = (sg_effect_operand_bytes_t){"next", 4};
  spec.deny_code = 1;
  roles.code_position = 1;
  mark.span = FIELD(18, 3);
  s = "send -c x ok next key";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_CODE && r.data_field == 5);
  mark.span = FIELD(8, 1);
  s = "send -c x ok next key";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  roles.code_position = 2;
  s = "send -c x ok next key";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void data_guard_requires_an_active_hard_boundary(void) {
  shell_act_entry_t e = clean;
  e.parameter_choices = true;
  e.extended_loops = true;
  st_policy_t *p = shape("send * * *");
  sg_act_mark_t mark = {FIELD(2, 3), 1};
  sg_act_data_t data = {.marks = &mark, .count = 1};
  sg_act_data_form_t spec = {.deny_argv = 1};
  sg_act_form_t f = {.shape = p, .data = &spec};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .data = &data};
  const char *s;
  sg_act_result_t r;
  sg_act_values_t values = {0};
  sg_act_option_t opts[] = {
      {.word = {"-v", 2}},
      {.word = {"-c", 2}, .values = &values},
      {.word = {"--run", 5}, .values = &values, .equals = true}};
  sg_act_settings_t settings = {
      .options = opts, .option_count = 3, .stop = {"--", 2}, .cluster = true};
  f.settings = &settings;
  spec.deny_argv = 0;
  sg_act_roles_t roles = {0};
  spec.roles = &roles;
  roles.after_stop = 1;
  mark.span = FIELD(11, 3);
  s = "send -c -- key";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_BOUNDARY && r.data_field == 3);
  s = "send -v -- key";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  settings.stop_at_data = true;
  s = "send ok -- key";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_BOUNDARY);
  st_policy_free(p);
}

static void environment_exposure_follows_the_real_exported_value(void) {
  shell_act_entry_t e = clean;
  e.parameter_choices = true;
  e.extended_loops = true;
  st_policy_t *p = shape("send *");
  sg_act_mark_t mark = {FIELD(2, 3), 1};
  sg_act_data_t data = {.marks = &mark, .count = 1};
  sg_act_data_form_t spec = {.deny_argv = 1};
  sg_act_form_t f = {.shape = p, .data = &spec};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .data = &data};
  const char *s;
  sg_act_result_t r;
  spec.deny_argv = 0;
  shell_act_initial_t seed = {.name = FIELD(0, 1), .absent = true};
  e.initial = &seed;
  e.initial_count = 1;
  e.bank_size = 96;
  sg_act_data_env_t binding = {.name = {"X", 1}, .deny = 1};
  spec.environment = &binding;
  spec.environment_count = 1;
  char buf[96];
  s = buf;
  strcpy(buf, "X=key; send plain");
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  strcpy(buf, "X=key; export X; send plain");
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_ENV && r.origin.start == 2 &&
        r.data_name == 1);
  strcpy(buf, "X=key send plain");
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_ENV);
  strcpy(buf, "X=key; export X; X=safe send plain");
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  binding.forbid_present = true;
  strcpy(buf, "X=; export X; send plain");
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_ENV);
  e.initial_count = 0;
  strcpy(buf, "X=key; send plain");
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void data_policy_sees_the_first_attempted_open_only(void) {
  shell_act_entry_t e = clean;
  e.parameter_choices = true;
  e.extended_loops = true;
  st_policy_t *p = shape("send *");
  sg_act_mark_t mark = {FIELD(2, 3), 1};
  sg_act_data_t data = {.marks = &mark, .count = 1};
  sg_act_data_form_t spec = {.deny_argv = 1};
  sg_act_form_t f = {.shape = p, .data = &spec};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .data = &data};
  const char *s;
  sg_act_result_t r;
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  e.io = &io;
  data.deny_output_path = 1;
  s = "X=key; : >\"$X\" 1>&2";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_OPEN && r.origin.start == 2 &&
        r.open_serial == 1);
  s = "X=key; : <\"$X\"";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "X=bad; : >\"$X\"";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_OPEN && r.report.setup_failures == 1);
  s = "X=key; : <bad >\"$X\"";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  data.deny_input_path = 1;
  data.deny_output_path = 0;
  s = "X=key; : <>\"$X\"";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_OPEN);
  st_policy_free(p);
}

static void diagnostics_follow_handle_identity_not_fd_spelling(void) {
  shell_act_entry_t e = clean;
  e.parameter_choices = true;
  e.extended_loops = true;
  st_policy_t *p = shape("send *");
  sg_act_mark_t mark = {FIELD(2, 3), 1};
  sg_act_data_t data = {.marks = &mark, .count = 1};
  sg_act_data_form_t spec = {.deny_argv = 1};
  sg_act_form_t f = {.shape = p, .data = &spec};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .data = &data};
  const char *s;
  sg_act_result_t r;
  spec.deny_argv = 0;
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  e.io = &io;
  sg_act_data_output_t flow = {.fields = 1, .fd = 2};
  spec.outputs = &flow;
  spec.output_count = 1;
  data.deny_inherited[2] = 1;
  s = "X=key; send \"$X\"";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_OUTPUT && r.fd == 2 && r.data_field == 1);
  s = "X=key; send \"$X\" 2>log";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "X=key; send \"$X\" 3>&2 2>log 2>&3";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_OUTPUT);
  s = "X=key; send \"$X\" 2>&1";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  e.io = NULL;
  s = "X=key; send \"$X\"";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void exported_values_can_reach_a_diagnostic_without_an_argument(void) {
  shell_act_entry_t e = clean;
  e.parameter_choices = true;
  e.extended_loops = true;
  st_policy_t *p = shape("send *");
  sg_act_mark_t mark = {FIELD(2, 3), 1};
  sg_act_data_t data = {.marks = &mark, .count = 1};
  sg_act_data_form_t spec = {.deny_argv = 1};
  sg_act_form_t f = {.shape = p, .data = &spec};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .data = &data};
  const char *s;
  sg_act_result_t r;
  spec.deny_argv = 0;
  shell_act_initial_t seed = {.name = FIELD(0, 1), .absent = true};
  e.initial = &seed;
  e.initial_count = 1;
  e.bank_size = 96;
  sg_act_data_env_t binding = {.name = {"X", 1}, .deny = 1};
  spec.environment = &binding;
  spec.environment_count = 1;
  char buf[96];
  s = buf;
  binding.deny = 0;
  binding.outputs = 4;
  data.deny_inherited[2] = 1;
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  e.io = &io;
  strcpy(buf, "X=key; export X; send plain");
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_OUTPUT && r.data_name == 1 && !r.data_field);
  strcpy(buf, "X=key; export X; send plain 2>log");
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  strcpy(buf, "X=key; export X; export -n X; send plain");
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  st_policy_free(p);
}

static void helper_diagnostics_need_actual_child_channels(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  st_policy_t *parent = shape("wrap * *"), *inner = shape("tool *");
  shell_act_candidate_t table[] = {{"/a/wrap", 7, 11}, {"/b/tool", 7, 22}};
  shell_act_search_t outer = {.candidates = table,
                              .count = 2,
                              .path = "/a",
                              .length = 2},
                     nested = outer;
  nested.path = "/b";
  e.search = &outer;
  sg_act_channels_t direct = {0}, child = {.explicit_input = 1};
  sg_act_form_t f = {.shape = inner, .channels = &child};
  sg_act_helper_t spec = {
      .field = 1, .forms = &f, .count = 1, .search = &nested};
  sg_act_form_t wrapper = {
      .shape = parent, .helper = &spec, .channels = &direct};
  sg_act_pair_t pair = {11, 22};
  sg_act_rule_t rule = {.forms = &wrapper,
                        .count = 1,
                        .pairs = &pair,
                        .pair_count = 1,
                        .check_channels = true,
                        .check_helpers = true};
  const char *s;
  sg_act_result_t r;
  rule.check_channels = false;
  sg_act_mark_t m = {FIELD(10, 3), 1};
  sg_act_data_t data = {.marks = &m, .count = 1, .deny_inherited = {[2] = 1}};
  sg_act_data_output_t flow = {.fields = 1, .fd = 2};
  sg_act_data_form_t parent_policy = {0},
                     child_policy = {.outputs = &flow, .output_count = 1};
  rule.data = &data;
  wrapper.data = &parent_policy;
  f.data = &child_policy;
  s = "wrap tool key";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_UNKNOWN);
  spec.same_channels = true;
  s = "wrap tool key";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_OUTPUT && r.helper == 22);
  spec.close_channels = 4;
  s = "wrap tool key";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  flow.fd = 3;
  s = "wrap tool key 3>&2";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_OUTPUT && r.fd == 3);
  st_policy_free(parent);
  st_policy_free(inner);
}

static void file_sink_uses_final_route_not_last_open_spelling(void) {
  shell_act_entry_t e = clean;
  e.parameter_choices = true;
  e.extended_loops = true;
  st_policy_t *p = shape("send *");
  sg_act_mark_t mark = {FIELD(2, 3), 1};
  sg_act_data_t data = {.marks = &mark, .count = 1};
  sg_act_data_form_t spec = {.deny_argv = 1};
  sg_act_form_t f = {.shape = p, .data = &spec};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .data = &data};
  const char *s;
  sg_act_result_t r;
  spec.deny_argv = 0;
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  e.io = &io;
  sg_act_data_output_t flow = {.fields = 1, .fd = 2};
  spec.outputs = &flow;
  spec.output_count = 1;
  data.deny_inherited[2] = 1;
  sg_act_data_file_t file = {.path = {"/work/log", 9}, .deny = 1};
  data.files = &file;
  data.file_count = 1;
  rule.cwd = (sg_effect_operand_bytes_t){"/work", 5};
  s = "X=key; send \"$X\" 2>>log";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_OUTPUT && r.fd == 2);
  s = "X=key; send \"$X\" 3>/work/log 2>&3 3>other";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_OUTPUT);
  s = "X=key; send \"$X\" 2>log 2>other";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  rule.cwd = (sg_effect_operand_bytes_t){0};
  s = "X=key; send \"$X\" 2>log";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void only_declared_reads_supply_diagnostic_content(void) {
  shell_act_entry_t e = clean;
  e.parameter_choices = true;
  e.extended_loops = true;
  st_policy_t *p = shape("send *");
  sg_act_mark_t mark = {FIELD(2, 3), 1};
  sg_act_data_t data = {.marks = &mark, .count = 1};
  sg_act_data_form_t spec = {.deny_argv = 1};
  sg_act_form_t f = {.shape = p, .data = &spec};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .data = &data};
  const char *s;
  sg_act_result_t r;
  spec.deny_argv = 0;
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  e.io = &io;
  sg_act_data_output_t flow = {.fields = 1, .fd = 2};
  spec.outputs = &flow;
  spec.output_count = 1;
  data.deny_inherited[2] = 1;
  sg_act_data_file_t file = {.path = {"/work/log", 9}, .deny = 1};
  data.files = &file;
  data.file_count = 1;
  rule.cwd = (sg_effect_operand_bytes_t){"/work", 5};
  flow.fields = 0;
  flow.inputs = 1;
  file.supplies = 1;
  file.deny = 0;
  s = "send x <log";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_OUTPUT);
  s = "send x <log 0<other";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "send x 3<log 0<&3 3<&-";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_OUTPUT);
  data.supplies[0] = 1;
  s = "send x";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_OUTPUT);
  flow.inputs = 0;
  s = "send x <log";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  st_policy_free(p);
}

static void file_content_can_be_sensitive_when_the_filename_is_not(void) {
  shell_act_entry_t e = clean;
  e.parameter_choices = true;
  e.extended_loops = true;
  st_policy_t *p = shape("send *");
  sg_act_mark_t mark = {FIELD(2, 3), 1};
  sg_act_data_t data = {.marks = &mark, .count = 1};
  sg_act_data_form_t spec = {.deny_argv = 1};
  sg_act_form_t f = {.shape = p, .data = &spec};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .data = &data};
  const char *s;
  sg_act_result_t r;
  spec.deny_argv = 0;
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  e.io = &io;
  sg_act_data_output_t flow = {.fields = 1, .fd = 2};
  spec.outputs = &flow;
  spec.output_count = 1;
  data.deny_inherited[2] = 1;
  sg_act_data_file_t file = {.path = {"/work/log", 9}, .deny = 1};
  data.files = &file;
  data.file_count = 1;
  rule.cwd = (sg_effect_operand_bytes_t){"/work", 5};
  flow.fields = 0;
  flow.file_fields = 1;
  file.supplies = 1;
  file.deny = 0;
  sg_act_access_t access = {.reads = 1};
  f.writes_known = true;
  f.access = &access;
  s = "send log";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_OUTPUT && r.data_field == 1);
  s = "send other";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "send log 2>other";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  access.reads = 0;
  s = "send log";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void possible_diagnostics_cannot_establish_a_required_supplier(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  e.foreground_pipes = true;
  st_policy_t *a = shape("alpha *"), *b = shape("beta"), *c = shape("gamma");
  sg_act_form_t f[] = {{.shape = a, .raw = 7}, {.shape = b}, {.shape = c}};
  sg_act_pipeline_rule_t pipes = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .pipeline = &pipes};
  const char *s;
  sg_act_result_t r;
  sg_act_stream_t out = {.emits = 1}, in = {.reject = 1}, empty = {0};
  f[0].stream = &out;
  f[1].stream = &in;
  f[2].stream = &empty;
  pipes.check_streams = true;
  sg_act_mark_t mark = {FIELD(6, 3), 1};
  sg_act_data_t data = {.marks = &mark, .count = 1};
  sg_act_data_output_t flow = {.fields = 1, .fd = 2};
  sg_act_data_form_t producer = {.outputs = &flow, .output_count = 1},
                     consumer = {0}, relay = {0};
  f[0].data = &producer;
  f[1].data = &consumer;
  f[2].data = &relay;
  rule.data = &data;
  out.emits = 0;
  s = "alpha key | beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "alpha key |& beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PIPE_FLOW && r.stream_classes == 1);
  s = "alpha key 2>&1 >log | beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PIPE_FLOW);
  s = "alpha key |& beta <ok";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  in.reject = 0;
  in.require = 1;
  s = "alpha key |& beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_PIPE_SUPPLIER);
  st_policy_free(a);
  st_policy_free(b);
  st_policy_free(c);
}

static void forwarding_depends_on_both_final_endpoints(void) {
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  shell_act_entry_t e = clean;
  e.io = &io;
  e.foreground_pipes = true;
  st_policy_t *a = shape("alpha *"), *b = shape("beta"), *c = shape("gamma");
  sg_act_form_t f[] = {{.shape = a, .raw = 7}, {.shape = b}, {.shape = c}};
  sg_act_pipeline_rule_t pipes = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .pipeline = &pipes};
  const char *s;
  sg_act_result_t r;
  sg_act_stream_t out = {.emits = 1}, in = {.reject = 1}, empty = {0};
  f[0].stream = &out;
  f[1].stream = &in;
  f[2].stream = &empty;
  pipes.check_streams = true;
  sg_act_mark_t mark = {FIELD(6, 3), 1};
  sg_act_data_t data = {.marks = &mark, .count = 1};
  sg_act_data_output_t flow = {.fields = 1, .fd = 2};
  sg_act_data_form_t producer = {.outputs = &flow, .output_count = 1},
                     consumer = {0}, relay = {0};
  f[0].data = &producer;
  f[1].data = &consumer;
  f[2].data = &relay;
  rule.data = &data;
  out.emits = 0;
  data.deny_inherited[2] = 1;
  in.reject = 0;
  sg_act_data_output_t copy = {.inputs = 1, .fd = 2};
  consumer.outputs = &copy;
  consumer.output_count = 1;
  s = "alpha key |& beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_OUTPUT && r.fd == 2);
  s = "alpha key |& beta 2>log";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "alpha key |& beta <ok";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  empty.forward = 1;
  s = "alpha key |& gamma | beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_OUTPUT);
  s = "alpha key |& gamma >log | beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  empty.forward = 0;
  s = "alpha key |& gamma | beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  out.emits = 1;
  s = "alpha key | beta";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_OUTPUT);
  st_policy_free(a);
  st_policy_free(b);
  st_policy_free(c);
}

static void grammar_selected_outputs_do_not_log_consumed_switches(void) {
  shell_act_entry_t e = clean;
  e.parameter_choices = true;
  e.extended_loops = true;
  st_policy_t *p = shape("send * *");
  sg_act_mark_t mark = {FIELD(2, 3), 1};
  sg_act_data_t data = {.marks = &mark, .count = 1};
  sg_act_data_form_t spec = {.deny_argv = 1};
  sg_act_form_t f = {.shape = p, .data = &spec};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .data = &data};
  const char *s;
  sg_act_result_t r;
  sg_act_values_t values = {0};
  sg_act_option_t opts[] = {
      {.word = {"-v", 2}},
      {.word = {"-c", 2}, .values = &values},
      {.word = {"--run", 5}, .values = &values, .equals = true}};
  sg_act_settings_t settings = {
      .options = opts, .option_count = 3, .stop = {"--", 2}, .cluster = true};
  f.settings = &settings;
  spec.deny_argv = 0;
  sg_act_roles_t roles = {0};
  spec.roles = &roles;
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  e.io = &io;
  data.deny_inherited[2] = 1;
  roles.operand_outputs = 4;
  mark.span = FIELD(8, 3);
  s = "send -c key";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "send -v key";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_OUTPUT && r.data_field == 2);
  roles.code_outputs = 4;
  opts[1].code_value = true;
  s = "send -c key";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_OUTPUT);
  s = "send -vckey x";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_OUTPUT && r.origin.length == 3);
  s = "send -vckey x 2>log";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  st_policy_free(p);
}

static void body_file_is_not_its_argument_label(void) {
  shell_act_entry_t e = clean;
  e.parameter_choices = true;
  e.extended_loops = true;
  st_policy_t *p = shape("send *");
  sg_act_mark_t mark = {FIELD(2, 3), 1};
  sg_act_data_t data = {.marks = &mark, .count = 1};
  sg_act_data_form_t spec = {.deny_argv = 1};
  sg_act_form_t f = {.shape = p, .data = &spec};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .data = &data};
  const char *s;
  sg_act_result_t r;
  spec.deny_argv = 0;
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  e.io = &io;
  sg_act_data_output_t flow = {.fields = 1, .fd = 2};
  spec.outputs = &flow;
  spec.output_count = 1;
  data.deny_inherited[2] = 1;
  sg_act_data_file_t file = {.path = {"/work/log", 9}, .deny = 1};
  data.files = &file;
  data.file_count = 1;
  rule.cwd = (sg_effect_operand_bytes_t){"/work", 5};
  spec.output_count = 0;
  spec.bodies = 1;
  spec.deny_body = 2;
  file.supplies = 2;
  sg_act_access_t access = {.reads = 1};
  f.writes_known = true;
  f.access = &access;
  s = "send log";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_BODY && r.data_field == 1 && r.classes == 2);
  s = "send /work/log";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_BODY);
  s = "send /other/log";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "X=log; send \"${X:-other}\"";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_BODY);
  access.reads = 0;
  s = "send log";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void partial_or_split_marks_do_not_certify_an_entire_value(void) {
  sg_act_mark_t marks[] = {
      {FIELD(1, 2), 3}, {FIELD(3, 3), 5}, {FIELD(6, 0), 7}};
  sg_act_data_t d = {.marks = marks, .count = 3};
  CHECK(sg_act_covered(&d, FIELD(2, 3)) == 1 &&
        sg_act_classes(&d, FIELD(2, 3)) == 7);
  CHECK(!sg_act_covered(&d, FIELD(0, 5)) && !sg_act_covered(&d, FIELD(2, 5)));
  CHECK(sg_act_covered(&d, FIELD(6, 0)) == 7 &&
        !sg_act_covered(&d, FIELD(1, 0)));
  marks[1].span.start = 4;
  marks[1].span.length = 2;
  CHECK(!sg_act_covered(&d, FIELD(2, 3)));
}

static void trusted_switch_cannot_vouch_for_unmarked_code(void) {
  shell_act_entry_t e = clean;
  e.parameter_choices = true;
  e.extended_loops = true;
  st_policy_t *p = shape("send * *");
  sg_act_mark_t mark = {FIELD(2, 3), 1};
  sg_act_data_t data = {.marks = &mark, .count = 1};
  sg_act_data_form_t spec = {.deny_argv = 1};
  sg_act_form_t f = {.shape = p, .data = &spec};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .data = &data};
  const char *s;
  sg_act_result_t r;
  sg_act_values_t values = {0};
  sg_act_option_t opts[] = {
      {.word = {"-v", 2}},
      {.word = {"-c", 2}, .values = &values},
      {.word = {"--run", 5}, .values = &values, .equals = true}};
  sg_act_settings_t settings = {
      .options = opts, .option_count = 3, .stop = {"--", 2}, .cluster = true};
  f.settings = &settings;
  spec.deny_argv = 0;
  sg_act_roles_t roles = {0};
  spec.roles = &roles;
  opts[2].code_value = true;
  spec.require_code = 1;
  mark.span = FIELD(6, 6);
  s = "send \"--run=key\" x";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_TRUST && r.data_field == 1 &&
        r.origin.length == 3);
  mark.span = FIELD(12, 2);
  s = "send \"--run=key\" x";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_TRUST);
  mark.span = FIELD(12, 3);
  s = "send \"--run=key\" x";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  spec.require_head = 1;
  s = "send \"--run=key\" x";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_TRUST && !r.data_field);
  mark.span = FIELD(0, 4);
  spec.code_fields = 2;
  s = "send ok key";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_TRUST && r.data_field == 2);
  st_policy_free(p);
}

static void each_segment_needs_exactly_one_code_source(void) {
  shell_act_entry_t e = clean;
  e.parameter_choices = true;
  e.extended_loops = true;
  st_policy_t *p = shape("send * * * * *");
  sg_act_mark_t mark = {FIELD(2, 3), 1};
  sg_act_data_t data = {.marks = &mark, .count = 1};
  sg_act_data_form_t spec = {.deny_argv = 1};
  sg_act_form_t f = {.shape = p, .data = &spec};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .data = &data};
  const char *s;
  sg_act_result_t r;
  sg_act_values_t values = {0};
  sg_act_option_t opts[] = {
      {.word = {"-v", 2}},
      {.word = {"-c", 2}, .values = &values},
      {.word = {"--run", 5}, .values = &values, .equals = true}};
  sg_act_settings_t settings = {
      .options = opts, .option_count = 3, .stop = {"--", 2}, .cluster = true};
  f.settings = &settings;
  spec.deny_argv = 0;
  sg_act_roles_t roles = {0};
  spec.roles = &roles;
  settings.segment = (sg_effect_operand_bytes_t){"next", 4};
  opts[1].code_value = true;
  roles.one_code = true;
  s = "send -c x next -c y";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  s = "send -c x next -v y";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_ARITY && r.segment == 2);
  s = "send -c x -c y a";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_ARITY && r.segment == 1);
  s = "send -c next a b c";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  roles.code_position = 1;
  s = "send -c x a b c";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.finding == SG_ACT_DATA_ARITY);
  s = "send a b next c d";
  r = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH);
  st_policy_free(p);
}

static void activation_lineage_tracks_real_parents(void) {
  const char *s = "f(){ leaf; }; g(){ f; leaf; }; g; f; leaf";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(r.calls == 3 && seen.count == 4 && seen.caller[0] == 1 &&
        seen.call[0] == 2 && seen.call[1] == 1 && seen.call[2] == 3 &&
        !seen.caller[2] && !seen.call[3]);
}

static void live_function_must_still_own_authority(void) {
  const char *s = "g(){ create A; }; f(){ lookup A; g; }; f";
  shell_act_entry_t e = clean;
  st_policy_t *a = shape("lookup *"), *b = shape("create *");
  sg_act_form_t forms[] = {{.shape = a, .flow_role = SG_ACT_PRODUCE, .key = 1},
                           {.shape = b, .flow_role = SG_ACT_CONSUME, .key = 1}};
  sg_act_flow_t flow = {.accepted = {{1}}, .keyed = true};
  sg_act_rule_t rule = {.forms = forms, .count = 2, .flow = &flow};
  flow.live_owner = true;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "f(){ lookup A; }; g(){ create A; }; f; g";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding == SG_ACT_FLOW_SCOPE);
  st_policy_free(a);
  st_policy_free(b);
}

static void entry_vector_survives_replacement(void) {
  const char *s = "f(){ shift; leaf \"$1\"; set -- C; leaf \"$1\"; }; f A B";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 2 && seen.entry_count[1] == 2 &&
        seen.first_arg[0] == seen.first_arg[1] && s[seen.first_arg[1]] == 'A' &&
        s[seen.arg[0]] == 'B' && s[seen.arg[1]] == 'C');
}

static void sibling_helpers_share_only_the_selected_scope(void) {
  const char *s = "a(){ lookup A; }; b(){ create A; }; run(){ a; b; }; run";
  shell_act_entry_t e = clean;
  st_policy_t *a = shape("lookup *"), *b = shape("create *");
  sg_act_form_t forms[] = {{.shape = a, .flow_role = SG_ACT_PRODUCE, .key = 1},
                           {.shape = b, .flow_role = SG_ACT_CONSUME, .key = 1}};
  sg_act_flow_t flow = {.accepted = {{1}}, .keyed = true};
  sg_act_rule_t rule = {.forms = forms, .count = 2, .flow = &flow};
  e.extended_loops = true;
  flow.owner_name = (sg_effect_operand_bytes_t){"run", 3};
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "run(){ if test \"$1\" = a; then lookup A; else create A; fi; }; run a; "
      "run b";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding == SG_ACT_FLOW_SCOPE);
  st_policy_free(a);
  st_policy_free(b);
}

static void original_owner_key_is_not_the_current_positional(void) {
  const char *s = "run(){ shift; lookup A; create A; }; run A B";
  shell_act_entry_t e = clean;
  st_policy_t *a = shape("lookup *"), *b = shape("create *");
  sg_act_form_t forms[] = {{.shape = a, .flow_role = SG_ACT_PRODUCE, .key = 1},
                           {.shape = b, .flow_role = SG_ACT_CONSUME, .key = 1}};
  sg_act_flow_t flow = {.accepted = {{1}}, .keyed = true};
  sg_act_rule_t rule = {.forms = forms, .count = 2, .flow = &flow};
  flow.owner_name = (sg_effect_operand_bytes_t){"run", 3};
  flow.owner_field = 1;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "run(){ shift; lookup B; create B; }; run A B";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding == SG_ACT_FLOW_SCOPE);
  st_policy_free(a);
  st_policy_free(b);
}

static void implicit_results_distinguish_direct_from_forwarded(void) {
  const char *s = "g(){ leaf; }; f(){ g; }; f; case $? in 9) hit;; esac; ! f; "
                  "case $? in 1) hit;; esac";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.case_dispatch = true;
  seen.status[0] = 9;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 4 && !seen.producer[1] && seen.forwarded[1] == 1 &&
        !seen.forwarded[3]);
}

static void returned_lookup_is_not_a_literal_success(void) {
  const char *s = "f(){ lookup A; }; f; case $? in 0) create A;; esac";
  shell_act_entry_t e = clean;
  st_policy_t *a = shape("lookup *"), *b = shape("create *");
  sg_act_form_t forms[] = {{.shape = a, .flow_role = SG_ACT_PRODUCE, .key = 1},
                           {.shape = b, .flow_role = SG_ACT_CONSUME, .key = 1}};
  sg_act_flow_t flow = {.accepted = {{1}}, .keyed = true};
  sg_act_rule_t rule = {.forms = forms, .count = 2, .flow = &flow};
  flow.forwarded_dispatch = true;
  e.case_dispatch = true;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "f(){ lookup A; return 0; }; f; case $? in 0) create A;; esac";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding ==
        SG_ACT_FLOW_DISPATCH);
  st_policy_free(a);
  st_policy_free(b);
}

static void bare_return_preserves_only_the_current_result(void) {
  const char *s = "f(){ lookup A; return; }; f; case $? in 0) create A;; esac";
  shell_act_entry_t e = clean;
  st_policy_t *a = shape("lookup *"), *b = shape("create *");
  sg_act_form_t forms[] = {{.shape = a, .flow_role = SG_ACT_PRODUCE, .key = 1},
                           {.shape = b, .flow_role = SG_ACT_CONSUME, .key = 1}};
  sg_act_flow_t flow = {.accepted = {{1}}, .keyed = true};
  sg_act_rule_t rule = {.forms = forms, .count = 2, .flow = &flow};
  flow.forwarded_dispatch = true;
  e.case_dispatch = true;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "f(){ lookup A; :; return; }; f; case $? in 0) create A;; esac";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding ==
        SG_ACT_FLOW_DISPATCH);
  st_policy_free(a);
  st_policy_free(b);
}

static void selected_arms_forward_only_executed_commands(void) {
  const char *s = "if true; then case x in x) lookup A;; esac; fi; case $? in "
                  "0) create A;; esac";
  shell_act_entry_t e = clean;
  st_policy_t *a = shape("lookup *"), *b = shape("create *");
  sg_act_form_t forms[] = {{.shape = a, .flow_role = SG_ACT_PRODUCE, .key = 1},
                           {.shape = b, .flow_role = SG_ACT_CONSUME, .key = 1}};
  sg_act_flow_t flow = {.accepted = {{1}}, .keyed = true};
  sg_act_rule_t rule = {.forms = forms, .count = 2, .flow = &flow};
  flow.forwarded_dispatch = true;
  e.case_dispatch = true;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "case x in x) lookup A;& y) true;; esac; case $? in 0) create A;; esac";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding ==
        SG_ACT_FLOW_DISPATCH);
  st_policy_free(a);
  st_policy_free(b);
}

static void loop_status_uses_final_body_not_guard(void) {
  const char *s =
      "for item in x y; do lookup A; done; case $? in 0) create A;; esac";
  shell_act_entry_t e = clean;
  st_policy_t *a = shape("lookup *"), *b = shape("create *");
  sg_act_form_t forms[] = {{.shape = a, .flow_role = SG_ACT_PRODUCE, .key = 1},
                           {.shape = b, .flow_role = SG_ACT_CONSUME, .key = 1}};
  sg_act_flow_t flow = {.accepted = {{1}}, .keyed = true};
  sg_act_rule_t rule = {.forms = forms, .count = 2, .flow = &flow};
  flow.forwarded_dispatch = true;
  e.extended_loops = true;
  e.case_dispatch = true;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "lookup A; while false; do lookup A; done; case $? in 0) create A;; esac";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding ==
        SG_ACT_FLOW_DISPATCH);
  s = "while lookup A; do break; done; case $? in 0) create A;; esac";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding ==
        SG_ACT_FLOW_DISPATCH);
  st_policy_free(a);
  st_policy_free(b);
}

static void handler_credit_expires_before_the_caller_resumes(void) {
  const char *s = "g(){ create A; }; f(){ lookup A; g; }; f";
  shell_act_entry_t e = clean;
  st_policy_t *a = shape("lookup *"), *b = shape("create *");
  sg_act_form_t forms[] = {{.shape = a, .flow_role = SG_ACT_PRODUCE, .key = 1},
                           {.shape = b, .flow_role = SG_ACT_CONSUME, .key = 1}};
  sg_act_flow_t flow = {.accepted = {{1}}, .keyed = true};
  sg_act_rule_t rule = {.forms = forms, .count = 2, .flow = &flow};
  flow.require_handler = true;
  flow.before_unwind = true;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "f(){ lookup A; return; }; f; create A";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding ==
        SG_ACT_FLOW_UNHANDLED);
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).witness.finding ==
        SG_ACT_FLOW_UNHANDLED);
  st_policy_free(a);
  st_policy_free(b);
}

static void child_snapshot_preserves_parent_bindings(void) {
  act_program_t p = {
      .source = "X A B a",
      .count = 5,
      .ops = {{.kind = ACT_ASSIGN, .head = FIELD(0, 1), .count = 1},
              {.kind = ACT_CHILD, .end = 4},
              {.kind = ACT_ASSIGN, .head = FIELD(0, 1), .count = 1, .words = 1},
              {.head = FIELD(6, 1), .count = 1, .words = 2},
              {.head = FIELD(6, 1), .count = 1, .words = 2}},
      .words = {{.bytes = FIELD(2, 1)},
                {.bytes = FIELD(4, 1)},
                {.role = ACT_NAMED, .bytes = FIELD(0, 1)}}};
  seen_t seen = {0};
  shell_act_report_t r;
  CHECK(act_analyze(&p, observe, &seen, &r) == SHELL_DEP_OK &&
        seen.count == 2 && seen.arg[0] == 4 && seen.arg[1] == 2 &&
        r.children == 1 && r.steps == 5);
}

static void child_scopes_follow_nesting_and_reentry(void) {
  act_program_t p = {.source = "a",
                     .count = 7,
                     .ops = {{.kind = ACT_CHILD, .end = 4},
                             {.kind = ACT_CHILD, .end = 3},
                             {.head = FIELD(0, 1)},
                             {.head = FIELD(0, 1)},
                             {.kind = ACT_CHILD, .end = 6},
                             {.head = FIELD(0, 1)},
                             {.head = FIELD(0, 1)}}};
  seen_t seen = {0};
  shell_act_report_t r;
  CHECK(act_analyze(&p, observe, &seen, &r) == SHELL_DEP_OK &&
        r.children == 3 && r.peak_children == 2 && seen.child[0] == 2 &&
        seen.outer_shell[0] == 1 && seen.child[1] == 1 && seen.child[2] == 3 &&
        !seen.child[3]);
}

static void subshell_inventory_ignores_case_closers_and_quotes(void) {
  const char *s = "( case x in x) ( leaf ')' );; esac )";
  shell_loop_span_t a[8];
  bool doc;
  size_t n;
  CHECK(shell_tokenizer_activation_spans(s, strlen(s), a, 8, &n, &doc) ==
        SHELL_OK);
  CHECK(!doc && n == 4 && a[0].kind == SHELL_LOOP_CHILD &&
        a[0].end == strlen(s) && a[3].kind == SHELL_LOOP_CHILD &&
        s[a[3].body_end] == ')' && a[3].end < a[0].end);
  CHECK(shell_tokenizer_activation_spans(s, strlen(s), a, 3, &n, &doc) ==
            SHELL_ETRUNC &&
        !n);
  CHECK(shell_tokenizer_analysis_spans(s, strlen(s), a, 8, &n, &doc, true) ==
            SHELL_OK &&
        n == 2);
}

static void child_profile_is_opt_in_and_lowers_entire_source(void) {
  const char *s = "X=A; ( X=B; leaf \"$X\"; ( exit 7 ) ); leaf \"$X\"";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  CHECK(shell_act_analyze(s, strlen(s), &clean, observe, &seen, &r) !=
            SHELL_DEP_OK &&
        !seen.count);
  e.subshells = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(r.children == 2 && r.peak_children == 2 && !r.explicit_exit &&
        seen.count == 2 && s[seen.arg[0]] == 'B' && s[seen.arg[1]] == 'A');
}

static void scope_flow_does_not_confuse_siblings(void) {
  const char *s = "f(){ create A; }; ( lookup A; f )";
  shell_act_entry_t e = clean;
  st_policy_t *a = shape("lookup *"), *b = shape("create *");
  sg_act_form_t forms[] = {{.shape = a, .flow_role = SG_ACT_PRODUCE, .key = 1},
                           {.shape = b, .flow_role = SG_ACT_CONSUME, .key = 1}};
  sg_act_flow_t flow = {.accepted = {{1}}, .keyed = true};
  sg_act_rule_t rule = {.forms = forms, .count = 2, .flow = &flow};
  e.subshells = true;
  flow.same_shell = true;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "( lookup A ); ( create A )";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding == SG_ACT_FLOW_SCOPE);
  s = "lookup A; ( create A )";
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).witness.finding ==
        SG_ACT_FLOW_SCOPE);
  st_policy_free(a);
  st_policy_free(b);
}

static void preparation_survives_but_does_not_enter_child(void) {
  const char *s = "lookup A; ( lookup B; create B ); create A";
  shell_act_entry_t e = clean;
  st_policy_t *a = shape("lookup *"), *b = shape("create *");
  sg_act_form_t forms[] = {{.shape = a, .flow_role = SG_ACT_PRODUCE, .key = 1},
                           {.shape = b, .flow_role = SG_ACT_CONSUME, .key = 1}};
  sg_act_flow_t flow = {.accepted = {{1}}, .keyed = true};
  sg_act_rule_t rule = {.forms = forms, .count = 2, .flow = &flow};
  e.subshells = true;
  forms[0].role = SG_ACT_PREPARE;
  forms[1].role = SG_ACT_USE;
  rule.flow = NULL;
  rule.prepared = true;
  rule.same_prepared_key = true;
  rule.consume_preparation = true;
  (void)flow;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "lookup A; ( create A )";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding == SG_ACT_UNPREPARED);
  s = "( lookup A ); ( create A )";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding == SG_ACT_UNPREPARED);
  st_policy_free(a);
  st_policy_free(b);
}

static void negated_children_suppress_inner_errexit(void) {
  const char *s = "set -e; ! ( alpha; beta ); case $? in 1) gamma;; esac";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.subshells = true;
  e.case_dispatch = true;
  seen.status[0] = 7;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 3 && seen.tested[0] && seen.tested[1] &&
        !seen.tested[2] && !seen.forwarded[2] && !r.aborted);
}

static void child_exit_is_a_result_not_a_parent_termination(void) {
  const char *s = "f(){ ( return 3 ); alpha; }; f; ( beta; exit ); case $? in "
                  "7) gamma;; esac";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.subshells = true;
  e.case_dispatch = true;
  seen.status[1] = 7;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 3 && seen.forwarded[2] == 2 && !r.explicit_exit &&
        r.child_returns == 1 && r.child_exits == 1);
}

static void child_setup_precedes_body_and_does_not_escape(void) {
  const char *s = "( alpha; beta ) >out 2>&1; ( skip ) >ok >bad || gamma";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  e.io = &io;
  e.subshells = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(r.opens == 3 && r.setup_failures == 1 && seen.count == 3 &&
        seen.out_fd[0] == 11 && seen.err_fd[1] == 11 && seen.out_fd[2] == 2);
}

static void brace_groups_do_not_fork_function_state(void) {
  const char *s = "f(){ { shift; X=\"$1\"; }; leaf \"$X\"; { return 7; }; "
                  "skip; }; f A B || recover \"$X\"";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.brace_groups = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 2 && !r.children && s[seen.arg[0]] == 'B' &&
        seen.arg[0] == seen.arg[1] && seen.depth[0] == 1 && !seen.depth[1]);
}

static void braces_restore_fds_even_on_return(void) {
  const char *s =
      "f(){ { alpha; return 3; } >out; }; f || beta; { skip; } >bad || gamma";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  e.io = &io;
  e.brace_groups = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(r.setup_failures == 1 && seen.count == 3 && seen.out_fd[0] == 11 &&
        seen.out_fd[1] == 2 && seen.out_fd[2] == 2);
}

static void compound_actions_cover_zero_and_repeated_bodies(void) {
  const char *s = "for x in a b; do emit \"$x\"; done >out; if false; then "
                  "skip; fi >empty; tail";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  e.io = &io;
  e.brace_groups = true;
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(r.opens == 2 && r.iterations == 2 && seen.count == 3 &&
        seen.out_fd[0] == 11 && seen.out_fd[1] == 11 && seen.out_fd[2] == 2);
}

static void negation_wraps_compound_setup_and_guards(void) {
  const char *s = "set -e; ! { false; alpha; }; ! { skip; } >bad && beta; ! if "
                  "true; then false; fi && gamma";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  e.io = &io;
  e.brace_groups = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(r.setup_failures == 1 && seen.count == 3 && seen.tested[0] &&
        !r.aborted && r.status == 0);
}

static void source_effect_survives_child_but_assignment_does_not(void) {
  const char *s = "X=A; ( . /i; alpha \"$X\" ); beta \"$X\"/iX=B; emit \"$X\"";
  unsigned n = 36;
  shell_act_file_t file = {FIELD(n, 2), FIELD(n + 2, 14), 23, 42};
  shell_act_entry_t e = clean;
  e.subshells = true;
  e.files = &file;
  e.file_count = 1;
  e.bank_size = strlen(s);
  seen_t seen = {0};
  shell_act_report_t r;
  CHECK(shell_act_analyze(s, n, &e, observe, &seen, &r) == SHELL_DEP_OK);
  CHECK(r.reads == 1 && r.read_set == 1 && seen.count == 3 &&
        seen.arg[0] == seen.arg[1] && s[seen.arg[0]] == 'B' &&
        s[seen.arg[2]] == 'A');
}

static void child_set_does_not_mutate_source_argument_storage(void) {
  const char *s = ". /i A B/i{ ( set -- C; alpha \"$1\" ); beta \"$1\"; }";
  unsigned n = 8;
  shell_act_file_t file = {FIELD(n, 2), FIELD(n + 2, 40), 23, 42};
  shell_act_entry_t e = clean;
  e.subshells = true;
  e.files = &file;
  e.file_count = 1;
  e.bank_size = strlen(s);
  e.brace_groups = true;
  seen_t seen = {0};
  shell_act_report_t r;
  CHECK(shell_act_analyze(s, n, &e, observe, &seen, &r) == SHELL_DEP_OK);
  CHECK(r.reads == 1 && r.children == 1 && seen.count == 2 &&
        s[seen.arg[0]] == 'C' && s[seen.arg[1]] == 'A');
}

static void child_failglob_is_not_parent_expansion_failure(void) {
  const char *s = "( shopt -s failglob; skip *.x; wrong ) || alpha; beta *.x";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  shell_act_directory_t dir = {0};
  e.subshells = true;
  e.directory = &dir;
  e.bank_size = strlen(s);
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 2 && r.child_glob_failures == 1 && !r.glob_failed &&
        !r.glob_options && seen.fields[1] == 1);
}

static void function_contract_observes_unmodified_completion(void) {
  const char *s = "f(){ return 7; }; ! f";
  shell_act_entry_t e = clean;
  sg_act_frame_t frame = {.definition = FIELD(0, 1)};
  sg_act_rule_t rule = {.frame = &frame};
  sg_act_outcomes_t allowed = {{128}};
  frame.returns = &allowed;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "f(){ exit 7; }; f";
  sg_act_result_t result = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(result.finding == SG_ACT_FRAME_RESULT);
  CHECK(result.frame_id == 1 && result.frame_status == 7);
  s = "f(){ return 1; }; ! f";
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).witness.finding ==
        SG_ACT_FRAME_RESULT);
}

static void function_input_shape_uses_expanded_call_not_body(void) {
  const char *s = "f(){ set -- other; }; g(){ f \"$@\"; }; g A B";
  shell_act_entry_t e = clean;
  sg_act_frame_t frame = {.definition = FIELD(0, 1)};
  sg_act_rule_t rule = {.frame = &frame};
  st_policy_t *allow = shape("f A B");
  frame.arguments = allow;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "f(){ set -- A B; }; f A C";
  sg_act_result_t result = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(result.finding == SG_ACT_FRAME_INPUT);
  st_policy_free(allow);
}

static void caller_constraint_does_not_skip_intermediate_frames(void) {
  const char *s = "f(){ :; }; g(){ f; }; g";
  shell_act_entry_t e = clean;
  sg_act_frame_t frame = {.definition = FIELD(0, 1)};
  sg_act_rule_t rule = {.frame = &frame};
  frame.check_caller = true;
  frame.caller = FIELD(11, 1);
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "f(){ :; }; g(){ h; }; h(){ f; }; g";
  sg_act_result_t result = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(result.finding == SG_ACT_FRAME_CALLER);
  CHECK(result.frame_id == 3);
  frame.caller = FIELD(0, 0);
  s = "f(){ :; }; f";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
}

static void remaining_fields_checked_before_pop(void) {
  const char *s = "f(){ shift; return; }; f A B";
  shell_act_entry_t e = clean;
  sg_act_frame_t frame = {.definition = FIELD(0, 1)};
  sg_act_rule_t rule = {.frame = &frame};
  e.subshells = true;
  st_policy_t *allow = shape("f B");
  frame.remaining = allow;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "f(){ ( shift ); return; }; f A B";
  sg_act_result_t result = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(result.finding == SG_ACT_FRAME_REMAINDER);
  st_policy_free(allow);
}

static void testing_an_outer_function_changes_nested_failure_discipline(void) {
  const char *s = "set -e; f(){ true; }; g(){ f; }; g";
  shell_act_entry_t e = clean;
  sg_act_frame_t frame = {.definition = FIELD(0, 1)};
  sg_act_rule_t rule = {.frame = &frame};
  frame.definition = FIELD(8, 1);
  frame.require_errexit = true;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "set -e; f(){ true; }; g(){ f; }; g || :";
  sg_act_result_t result = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(result.finding == SG_ACT_FRAME_CONTEXT);
  frame.require_errexit = false;
  frame.require_tested = true;
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).complete && result.frame_id == 2);
}

static void entry_budget_counts_body_not_syntax(void) {
  const char *s = "f(){ :; }; false && f; f";
  shell_act_entry_t e = clean;
  sg_act_frame_t frame = {.definition = FIELD(0, 1)};
  sg_act_rule_t rule = {.frame = &frame};
  e.extended_loops = true;
  frame.minimum_calls = frame.maximum_calls = 1;
  frame.limit_calls = true;
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  e.io = &io;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "f(){ :; }; for x in a b; do f; done";
  sg_act_result_t result = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(result.finding == SG_ACT_FRAME_COUNT);
  CHECK(result.selected_calls == 2 && result.frame_id == 2);
  s = "f(){ :; }; f >bad";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding == SG_ACT_FRAME_COUNT);
}

static void one_call_cannot_compensate_for_another(void) {
  const char *s = "f(){ emit \"$1\"; }; f A; f B";
  shell_act_entry_t e = clean;
  sg_act_frame_t frame = {.definition = FIELD(0, 1)};
  sg_act_rule_t rule = {.frame = &frame};
  st_policy_t *p = shape("emit *");
  sg_act_form_t form = {.shape = p, .frame_event = true, .key = 1};
  rule.forms = &form;
  rule.count = 1;
  e.extended_loops = true;
  frame.minimum_events = 1;
  frame.success_only = true;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "f(){ if test \"$1\" = A; then emit A; emit A; fi; }; f A; f B";
  sg_act_result_t result = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(result.finding == SG_ACT_FRAME_EVENTS);
  CHECK(result.frame_id == 2);
  frame.bound_events = true;
  frame.maximum_events = 1;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).frame_id == 1);
  st_policy_free(p);
}

static void descendant_accounting_stops_at_recursive_owner(void) {
  const char *s = "f(){ g \"$1\"; shift; if (( $# )); then f \"$@\"; fi; }; "
                  "g(){ emit \"$1\"; }; f A B";
  shell_act_entry_t e = clean;
  sg_act_frame_t frame = {.definition = FIELD(0, 1)};
  sg_act_rule_t rule = {.frame = &frame};
  st_policy_t *p = shape("emit *");
  sg_act_form_t form = {.shape = p, .frame_event = true, .key = 1};
  rule.forms = &form;
  rule.count = 1;
  frame.descendants = frame.confined = frame.bound_events = true;
  frame.minimum_events = frame.maximum_events = 1;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "f(){ g; }; g(){ emit A; }; f; g";
  sg_act_result_t result = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(result.finding == SG_ACT_FRAME_ESCAPE);
  CHECK(result.ordinal == 1);
  st_policy_free(p);
}

static void entry_origin_is_not_interchangeable_with_equal_text(void) {
  const char *s = "f(){ shift; g \"$1\"; }; g(){ emit \"$1\"; }; f B A";
  shell_act_entry_t e = clean;
  sg_act_frame_t frame = {.definition = FIELD(0, 1)};
  sg_act_rule_t rule = {.frame = &frame};
  st_policy_t *p = shape("emit *");
  sg_act_form_t form = {.shape = p, .frame_event = true, .key = 1};
  rule.forms = &form;
  rule.count = 1;
  frame.descendants = frame.same_origin = true;
  frame.entry_field = 2;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "f(){ shift; g A; }; g(){ emit \"$1\"; }; f B A";
  sg_act_result_t result = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(result.finding == SG_ACT_FRAME_KEY);
  frame.same_origin = false;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "f(){ emit A; }; f A";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding == SG_ACT_FRAME_KEY);
  st_policy_free(p);
}

static void frame_forwarding_preserves_the_request_not_its_number(void) {
  const char *s = "f(){ g; return; }; g(){ emit A; }; f";
  shell_act_entry_t e = clean;
  sg_act_frame_t frame = {.definition = FIELD(0, 1)};
  sg_act_rule_t rule = {.frame = &frame};
  st_policy_t *p = shape("emit *");
  sg_act_form_t form = {.shape = p, .frame_event = true, .key = 1};
  rule.forms = &form;
  rule.count = 1;
  frame.forward_last = frame.descendants = true;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "f(){ emit A; return 0; }; f";
  sg_act_result_t result = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(result.finding == SG_ACT_FRAME_FORWARD);
  form.alternative = true;
  form.other = 9;
  s = "f(){ emit A; }; f";
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.status == SG_EFFECT_NO_MATCH);
  st_policy_free(p);
}

static void early_failure_is_not_erased_by_later_success(void) {
  const char *s = "f(){ emit A; return 2; }; f";
  shell_act_entry_t e = clean;
  sg_act_frame_t frame = {.definition = FIELD(0, 1)};
  sg_act_rule_t rule = {.frame = &frame};
  st_policy_t *p = shape("emit *");
  sg_act_form_t form = {.shape = p, .frame_event = true, .key = 1};
  rule.forms = &form;
  rule.count = 1;
  frame.no_mask = true;
  form.raw = 13;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "f(){ emit A; true; }; f";
  sg_act_result_t result = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(result.finding == SG_ACT_FRAME_MASKED);
  CHECK(result.prior_status == 13);
  form.alternative = true;
  form.other = 0;
  s = "f(){ emit A || emit B; }; f";
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.witness.finding == SG_ACT_FRAME_MASKED &&
        paths.witness.prior_status == 13);
  st_policy_free(p);
}

static void inherited_activation_is_not_the_same_shell(void) {
  const char *s = "f(){ g; }; g(){ emit A; }; ( f )";
  shell_act_entry_t e = clean;
  sg_act_frame_t frame = {.definition = FIELD(0, 1)};
  sg_act_rule_t rule = {.frame = &frame};
  st_policy_t *p = shape("emit *");
  sg_act_form_t form = {.shape = p, .frame_event = true, .key = 1};
  rule.forms = &form;
  rule.count = 1;
  e.subshells = true;
  frame.same_shell = frame.descendants = true;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "f(){ ( g ); }; g(){ emit A; }; f";
  sg_act_result_t result = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(result.finding == SG_ACT_FRAME_ESCAPE);
  CHECK(result.frame_id == 1);
  s = "f(){ ( ( emit A ) ); }; ( f )";
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).witness.finding ==
        SG_ACT_FRAME_ESCAPE);
  st_policy_free(p);
}

static void forwarding_does_not_normalize_repeated_or_empty_arguments(void) {
  const char *s = "f(){ emit tag \"$@\"; }; f A \"\" A";
  shell_act_entry_t e = clean;
  sg_act_frame_t frame = {.definition = FIELD(0, 1)};
  sg_act_rule_t rule = {.frame = &frame};
  st_policy_t *p = shape("emit *");
  sg_act_form_t form = {.shape = p, .frame_event = true, .key = 1};
  rule.forms = &form;
  rule.count = 1;
  frame.same_origin = true;
  frame.forward_from = 2;
  st_policy_free(p);
  form.shape = p = shape("emit tag * * *");
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "f(){ emit tag \"$3\" \"$2\" \"$1\"; }; f A \"\" A";
  sg_act_result_t result = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(result.finding == SG_ACT_FRAME_VECTOR);
  frame.same_origin = false;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "f(){ emit tag A A A; }; f A A";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding ==
        SG_ACT_FRAME_VECTOR);
  st_policy_free(p);
}

static void
ordered_sweep_rejects_repeated_equal_supplier_and_missing_tail(void) {
  const char *s = "f(){ for x; do emit \"$x\"; done; }; f A A B";
  shell_act_entry_t e = clean;
  sg_act_frame_t frame = {.definition = FIELD(0, 1)};
  sg_act_rule_t rule = {.frame = &frame};
  st_policy_t *p = shape("emit *");
  sg_act_form_t form = {.shape = p, .frame_event = true, .key = 1};
  rule.forms = &form;
  rule.count = 1;
  frame.same_origin = frame.ordered_sweep = true;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "f(){ emit \"$1\"; emit \"$1\"; emit \"$3\"; }; f A A B";
  sg_act_result_t result = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(result.finding == SG_ACT_FRAME_ORDER);
  s = "f(){ emit A; }; f A B";
  frame.same_origin = false;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding == SG_ACT_FRAME_ORDER);
  st_policy_free(p);
}

static void prefix_can_stop_on_failure_but_cannot_skip_the_failed_item(void) {
  const char *s = "f(){ emit A || return 7; emit B; }; f A B";
  shell_act_entry_t e = clean;
  sg_act_frame_t frame = {.definition = FIELD(0, 1)};
  sg_act_rule_t rule = {.frame = &frame};
  st_policy_t *p = shape("emit *");
  sg_act_form_t form = {.shape = p, .frame_event = true, .key = 1};
  rule.forms = &form;
  rule.count = 1;
  frame.successful_prefix = true;
  form.raw = 7;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "f(){ emit A; emit B; }; f A B";
  sg_act_result_t result = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(result.finding == SG_ACT_FRAME_ORDER);
  s = "f(){ emit A || return 7; emit B; }; f A B";
  form.alternative = true;
  form.other = 0;
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.status == SG_EFFECT_NO_MATCH);
  st_policy_free(p);
}

static void reopening_the_same_path_does_not_preserve_a_function_handle(void) {
  const char *s = "f(){ g; }; g(){ emit A 2>&1; }; f >out";
  shell_act_entry_t e = clean;
  sg_act_frame_t frame = {.definition = FIELD(0, 1)};
  sg_act_rule_t rule = {.frame = &frame};
  st_policy_t *p = shape("emit *");
  sg_act_form_t form = {.shape = p, .frame_event = true, .key = 1};
  rule.forms = &form;
  rule.count = 1;
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  e.io = &io;
  frame.preserve_fds = 2;
  frame.descendants = true;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "f(){ g; }; g(){ emit A >out; }; f >out";
  sg_act_result_t result = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(result.finding == SG_ACT_FRAME_HANDLE);
  CHECK(result.report.opens == 2);
  e.io = NULL;
  s = "f(){ emit A; }; f";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void failed_setup_is_not_an_absent_or_successful_command(void) {
  const char *s = "f(){ :; }; true >bad; f";
  shell_act_entry_t e = clean;
  sg_act_frame_t frame = {.definition = FIELD(0, 1)};
  sg_act_rule_t rule = {.frame = &frame};
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  e.io = &io;
  e.subshells = true;
  frame.no_masked_setup = true;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "f(){ ( g >bad ) || :; }; g(){ :; }; f";
  sg_act_result_t result = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(result.finding == SG_ACT_FRAME_SETUP);
  CHECK(result.report.calls == 1 && result.report.setup_failures == 1);
  s = "f(){ true >bad; }; f";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
}

static void dynamic_scope_requires_a_real_local_owner(void) {
  const char *s = "f(){ local X=A; g; }; g(){ X=B; }; f";
  shell_act_entry_t e = clean;
  sg_act_frame_t frame = {.definition = FIELD(0, 1)};
  sg_act_rule_t rule = {.frame = &frame};
  frame.local_name = (sg_effect_operand_bytes_t){"X", 1};
  e.extended_loops = true;
  e.subshells = true;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "f(){ g; }; g(){ X=B; }; X=A; f; X=A";
  sg_act_result_t result = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(result.finding == SG_ACT_FRAME_STORE);
  s = "f(){ for X in A B; do :; done; }; f";
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).witness.finding ==
        SG_ACT_FRAME_STORE);
  s = "f(){ ( X=B ); }; X=A; f";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
}

static void option_contract_distinguishes_local_flags_from_shopt_leaks(void) {
  const char *s = "f(){ local -; set -f; return 7; }; f";
  shell_act_entry_t e = clean;
  sg_act_frame_t frame = {.definition = FIELD(0, 1)};
  sg_act_rule_t rule = {.frame = &frame};
  frame.restore_options = true;
  shell_act_directory_t dir = {0};
  e.directory = &dir;
  e.bank_size = strlen(s);
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "f(){ local -; shopt -s nullglob; }; f";
  e.bank_size = strlen(s);
  sg_act_result_t result = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(result.finding == SG_ACT_FRAME_OPTIONS);
  s = "f(){ ( shopt -s nullglob ); }; f";
  e.subshells = true;
  e.bank_size = strlen(s);
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
}

static void bank_positionals_distinguish_zero_and_one_empty_argument(void) {
  const char *s = "alpha \"$@\"; beta \"$1\"x y--";
  unsigned n = 21;
  shell_source_span_t fields[] = {FIELD(21, 0), FIELD(21, 3), FIELD(24, 2)};
  shell_act_args_t initial = {fields, 3};
  shell_act_entry_t e = clean;
  e.positionals = &initial;
  e.bank_size = strlen(s);
  seen_t seen = {0};
  shell_act_report_t report = {0};
  CHECK(shell_act_analyze(s, n, &e, observe, &seen, &report) == SHELL_DEP_OK);
  CHECK(!report.calls && seen.count == 2 && seen.fields[0] == 3 &&
        seen.fields[1] == 1 && seen.arg[1] == n);
  initial.count = 0;
  CHECK(shell_act_analyze(s, 10, &e, observe, &(seen_t){0}, &report) ==
        SHELL_DEP_OK);
  fields[0] = FIELD(n, 99);
  initial.count = 1;
  CHECK(shell_act_analyze(s, n, &e, observe, &seen, &report) ==
        SHELL_DEP_EUNMODELED);
}

static void root_replacements_do_not_escape_or_alias_function_arguments(void) {
  const char *s = "f(){ shift; alpha \"$@\"; }; f \"$@\"; shift 8 || beta "
                  "\"$1\"; shift; set -- \"$@\" X; gamma \"$@\"ABC";
  unsigned n = 89;
  shell_source_span_t fields[] = {FIELD(89, 1), FIELD(90, 1), FIELD(91, 1)};
  shell_act_args_t initial = {fields, 3};
  shell_act_entry_t e = clean;
  e.positionals = &initial;
  e.bank_size = strlen(s);
  seen_t seen = {0};
  shell_act_report_t report = {0};
  CHECK(shell_act_analyze(s, n, &e, observe, &seen, &report) == SHELL_DEP_OK);
  CHECK(seen.count == 3 && seen.fields[0] == 2 && seen.arg[1] == n &&
        seen.arg[2] == n + 1 && seen.fields[2] == 3 && fields[0].start == n);
}

static void root_loop_keeps_snapshot_when_shifted(void) {
  const char *s = "for x; do alpha \"$x\"; shift; done; set -- A B C; for x in "
                  "\"${@:2}\"; do beta \"$x\"; set --; doneDE";
  unsigned n = 94;
  shell_source_span_t fields[] = {FIELD(94, 1), FIELD(95, 1)};
  shell_act_args_t initial = {fields, 2};
  shell_act_entry_t e = clean;
  e.positionals = &initial;
  e.bank_size = strlen(s);
  seen_t seen = {0};
  shell_act_report_t report = {0};
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, n, &e, observe, &seen, &report) == SHELL_DEP_OK);
  CHECK(seen.count == 4 && report.iterations == 4 && seen.arg[1] == n + 1 &&
        s[seen.arg[2]] == 'B' && s[seen.arg[3]] == 'C');
}

static void root_arity_tracks_shift_and_exhaustion(void) {
  const char *s =
      "while (( $# )); do alpha \"$1\"; shift; done; (( $# == 0 )) && betaBC";
  unsigned n = 65;
  shell_source_span_t fields[] = {FIELD(65, 0), FIELD(65, 1), FIELD(66, 1)};
  shell_act_args_t initial = {fields, 3};
  shell_act_entry_t e = clean;
  e.positionals = &initial;
  e.bank_size = strlen(s);
  seen_t seen = {0};
  shell_act_report_t report = {0};
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, n, &e, observe, &seen, &report) == SHELL_DEP_OK);
  CHECK(seen.count == 4 && report.iterations == 3 && report.guard_visits == 4 &&
        seen.arg[2] == n + 1 && !report.status);
}

static void root_case_retest_reads_updated_frame(void) {
  const char *s = "case \"$1\" in A) shift; alpha \"$1\";;& \"$2\") beta;; "
                  "esac; case $# in 2) gamma;; esacABA";
  unsigned n = 82;
  shell_source_span_t fields[] = {FIELD(82, 1), FIELD(83, 1), FIELD(84, 1)};
  shell_act_args_t initial = {fields, 3};
  shell_act_entry_t e = clean;
  e.positionals = &initial;
  e.bank_size = strlen(s);
  seen_t seen = {0};
  shell_act_report_t report = {0};
  e.case_dispatch = true;
  CHECK(shell_act_analyze(s, n, &e, observe, &seen, &report) == SHELL_DEP_OK);
  CHECK(seen.count == 3 && seen.arg[0] == n + 1 && report.arms == 3 &&
        seen.arm[1] == 2);
}

static void positional_prefix_does_not_replace_inherited_value(void) {
  const char *s = "MODE=\"$1\" alpha; beta"
                  "newold";
  unsigned n = (unsigned)strlen(s) - 6;
  shell_source_span_t word = FIELD(n, 3);
  shell_act_args_t initial = {&word, 1};
  shell_act_initial_t base = {
      .name = FIELD(0, 4), .value = FIELD(n + 3, 3), .exported = true};
  shell_act_entry_t e = clean;
  e.positionals = &initial;
  e.initial = &base;
  e.initial_count = 1;
  e.bank_size = strlen(s);
  env_seen_t seen = {0};
  shell_act_report_t report;
  CHECK(shell_act_analyze(s, n, &e, observe_env, &seen, &report) ==
            SHELL_DEP_OK &&
        seen.count == 2 && seen.start[0] == n && seen.start[1] == n + 3);
}

static void indexed_length_respects_active_character_mode(void) {
  const char *s = "(( ${#1} == 1 )) && alpha; shift; (( ${#1} == 0 )) && beta"
                  "å";
  unsigned n = (unsigned)strlen(s) - 2;
  shell_source_span_t x = FIELD(n, 2);
  shell_act_args_t initial = {&x, 1};
  shell_act_entry_t e = clean;
  e.positionals = &initial;
  e.bank_size = strlen(s);
  seen_t seen = {0};
  shell_act_report_t r;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_UTF8;
  CHECK(shell_act_analyze(s, n, &e, observe, &seen, &r) == SHELL_DEP_OK &&
        seen.count == 2);
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, n, &e, observe, &seen, &r) == SHELL_DEP_OK &&
        seen.count == 1);
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_EITHER;
  CHECK(shell_act_analyze(s, n, &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
}

static void root_input_membership_uses_bank_not_replacement(void) {
  const char *base = "shift; emit \"$1\"", *s = "shift; emit \"$1\"AB";
  unsigned n = (unsigned)strlen(base);
  shell_source_span_t data[2] = {FIELD(n + 0, 1), FIELD(n + 1, 1)};
  shell_act_args_t initial = {data, 2};
  shell_act_entry_t e = clean;
  e.positionals = &initial;
  e.bank_size = strlen(s);
  st_policy_t *p = shape("emit *");
  sg_act_form_t form = {.shape = p, .input_event = true, .key = 1};
  sg_act_input_t input = {0};
  sg_act_rule_t rule = {.forms = &form, .count = 1, .input = &input};
  input.same_origin = true;
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_NO_MATCH);
  base = "set -- A B; emit \"$1\"";
  s = "set -- A B; emit \"$1\"AB";
  n = (unsigned)strlen(base);
  e.bank_size = strlen(s);
  for (unsigned j = 0; j < initial.count; ++j)
    data[j].start = n + j;

  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_INPUT_KEY);
  input.same_origin = false;
  CHECK(sg_act_paths(s, n, &e, &rule).status == SG_EFFECT_NO_MATCH);
  st_policy_free(p);
}

static void repeated_input_obligations_require_distinct_occurrences(void) {
  const char *base = "for x; do emit \"$x\"; done",
             *s = "for x; do emit \"$x\"; doneAA";
  unsigned n = (unsigned)strlen(base);
  shell_source_span_t data[2] = {FIELD(n + 0, 1), FIELD(n + 1, 1)};
  shell_act_args_t initial = {data, 2};
  shell_act_entry_t e = clean;
  e.positionals = &initial;
  e.bank_size = strlen(s);
  st_policy_t *p = shape("emit *");
  sg_act_form_t form = {.shape = p, .input_event = true, .key = 1};
  sg_act_input_t input = {0};
  sg_act_rule_t rule = {.forms = &form, .count = 1, .input = &input};
  input.same_origin = input.complete = true;
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_NO_MATCH);
  base = "emit \"$1\"; emit \"$1\"";
  s = "emit \"$1\"; emit \"$1\"AA";
  n = (unsigned)strlen(base);
  e.bank_size = strlen(s);
  for (unsigned j = 0; j < initial.count; ++j)
    data[j].start = n + j;

  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_INPUT_REPEAT);
  CHECK(got.input_mask == 1);
  input.same_origin = false;
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_NO_MATCH);
  st_policy_free(p);
}

static void tuple_membership_rejects_cross_products(void) {
  const char *base = "emit \"$1\" \"$2\"; shift 2; emit \"$1\" \"$2\"",
             *s = "emit \"$1\" \"$2\"; shift 2; emit \"$1\" \"$2\"AXBY";
  unsigned n = (unsigned)strlen(base);
  shell_source_span_t data[4] = {FIELD(n + 0, 1), FIELD(n + 1, 1),
                                 FIELD(n + 2, 1), FIELD(n + 3, 1)};
  shell_act_args_t initial = {data, 4};
  shell_act_entry_t e = clean;
  e.positionals = &initial;
  e.bank_size = strlen(s);
  st_policy_t *p = shape("emit * *");
  sg_act_form_t form = {.shape = p, .input_event = true, .key = 1};
  sg_act_input_t input = {0};
  sg_act_rule_t rule = {.forms = &form, .count = 1, .input = &input};
  input.record_width = 2;
  input.complete = true;
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_NO_MATCH);
  base = "emit \"$1\" \"$4\"; emit \"$3\" \"$2\"";
  s = "emit \"$1\" \"$4\"; emit \"$3\" \"$2\"AXBY";
  n = (unsigned)strlen(base);
  e.bank_size = strlen(s);
  for (unsigned j = 0; j < initial.count; ++j)
    data[j].start = n + j;

  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_INPUT_KEY);
  CHECK(got.ordinal == 0);
  input.record_width = 3;
  CHECK(sg_act_paths(s, n, &e, &rule).witness.finding == SG_ACT_INPUT_SHAPE);
  st_policy_free(p);
}

static void ordered_input_cannot_skip_a_failed_record(void) {
  const char *base = "emit A; emit B", *s = "emit A; emit BAB";
  unsigned n = (unsigned)strlen(base);
  shell_source_span_t data[2] = {FIELD(n + 0, 1), FIELD(n + 1, 1)};
  shell_act_args_t initial = {data, 2};
  shell_act_entry_t e = clean;
  e.positionals = &initial;
  e.bank_size = strlen(s);
  st_policy_t *p = shape("emit *");
  sg_act_form_t form = {.shape = p, .input_event = true, .key = 1};
  sg_act_input_t input = {0};
  sg_act_rule_t rule = {.forms = &form, .count = 1, .input = &input};
  input.ordered = input.success_only = true;
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_NO_MATCH);
  base = "emit B; emit A";
  s = "emit B; emit AAB";
  n = (unsigned)strlen(base);
  e.bank_size = strlen(s);
  for (unsigned j = 0; j < initial.count; ++j)
    data[j].start = n + j;

  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_INPUT_ORDER);
  s = "emit A; emit BAB";
  n = 14;
  data[0] = FIELD(n, 1);
  data[1] = FIELD(n + 1, 1);
  e.bank_size = strlen(s);
  form.alternative = true;
  form.other = 8;
  CHECK(sg_act_paths(s, n, &e, &rule).witness.finding == SG_ACT_INPUT_ORDER);
  st_policy_free(p);
}

static void input_progress_requires_corresponding_shift(void) {
  const char *base = "emit \"$1\" && shift; exit 7",
             *s = "emit \"$1\" && shift; exit 7AB";
  unsigned n = (unsigned)strlen(base);
  shell_source_span_t data[2] = {FIELD(n + 0, 1), FIELD(n + 1, 1)};
  shell_act_args_t initial = {data, 2};
  shell_act_entry_t e = clean;
  e.positionals = &initial;
  e.bank_size = strlen(s);
  st_policy_t *p = shape("emit *");
  sg_act_form_t form = {.shape = p, .input_event = true, .key = 1};
  sg_act_input_t input = {0};
  sg_act_rule_t rule = {.forms = &form, .count = 1, .input = &input};
  input.resume_suffix = input.ordered = input.success_only = true;
  form.raw = 9;
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_NO_MATCH);
  base = "emit \"$1\"; shift; exit 7";
  s = "emit \"$1\"; shift; exit 7AB";
  n = (unsigned)strlen(base);
  e.bank_size = strlen(s);
  for (unsigned j = 0; j < initial.count; ++j)
    data[j].start = n + j;

  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_INPUT_SUFFIX);
  CHECK(got.report.status == 7 && !got.input_mask);
  form.raw = 0;
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_NO_MATCH);
  st_policy_free(p);
}

static void typed_status_is_not_an_empty_source_span(void) {
  act_program_t p = {
      .source = "a X",
      .count = 4,
      .ops = {{.head = FIELD(0, 1)},
              {.kind = ACT_ASSIGN, .head = FIELD(2, 1), .count = 1},
              {.kind = ACT_FIXED},
              {.kind = ACT_TERMINATE_VALUE, .words = 1, .count = 1}},
      .words = {{.role = ACT_RESULT},
                {.role = ACT_NAMED, .bytes = FIELD(2, 1)}}};
  for (unsigned i = 0; i < 256; ++i) {
    seen_t seen = {.status = {(unsigned char)i}};
    shell_act_report_t report;
    CHECK(act_analyze(&p, observe, &seen, &report) == SHELL_DEP_OK &&
          report.explicit_exit && report.status == i);
  }
  p.ops[3].kind = ACT_REQUEST;
  p.ops[3].head = FIELD(0, 1);
  shell_act_report_t r = {0};
  CHECK(act_analyze(&p, observe, &(seen_t){0}, &r) == SHELL_DEP_EUNMODELED);
}

static void
saved_case_projects_decimal_without_relabeling_current_status(void) {
  const char *s = "a; X=A; case \"$X\" in 127) alpha;; *) beta;; esac";
  act_program_t p;
  shell_act_entry_t e = clean;
  e.case_dispatch = true;
  CHECK(act_prepare(s, strlen(s), &e, &p) == SHELL_DEP_OK);
  p.words[p.ops[1].words].role = ACT_RESULT;
  seen_t seen = {.status = {127}};
  shell_act_report_t r;
  CHECK(act_analyze(&p, observe, &seen, &r) == SHELL_DEP_OK &&
        seen.count == 2 && seen.captured[1] == 1 && seen.saved_byte[1] == 127 &&
        !seen.producer[1] && s[seen.head[1]] == 'a');
}

static void status_copy_survives_nested_shadow_and_later_commands(void) {
  const char *s = "f(){ local X=\"$?\"; Y=$X; beta; return \"$Y\"; }; X=outer; "
                  "alpha; f; case $? in 17) gamma \"$X\";; esac";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.saved_results = true;
  e.case_dispatch = true;
  e.extended_loops = true;
  seen.status[0] = 17;
  seen.status[1] = 7;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 3 && seen.forwarded[2] == 1 &&
        !memcmp(s + seen.arg[2], "outer", 5));
  e.saved_results = false;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &(seen_t){0}, &r) ==
        SHELL_DEP_EUNMODELED);
}

static void status_zero_is_present_and_nonempty_in_choices(void) {
  const char *s =
      "f(){ X=$?; Y=\"${X:+ok}\"; case \"${X:-$unknown}\" in 0) beta \"$Y\";; "
      "esac; return \"${X:-7}\"; }; alpha; f; case $? in 0) gamma;; esac";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.saved_results = true;
  e.case_dispatch = true;
  e.extended_loops = true;
  e.parameter_choices = true;
  seen.status[1] = 7;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 3 && seen.captured[1] == 1 && seen.forwarded[2] == 1 &&
        !memcmp(s + seen.arg[1], "ok", 2));
}

static void saved_pattern_retest_sees_new_binding_only(void) {
  const char *s = "alpha; X=$?; case \"$X\" in 12) beta; X=$?;;& \"$X\") "
                  "wrong;; 12) gamma;; esac";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.saved_results = true;
  e.case_dispatch = true;
  e.extended_loops = true;
  seen.status[0] = 12;
  seen.status[1] = 13;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 3 && seen.captured[2] == 1 && seen.saved_byte[2] == 12 &&
        s[seen.head[2]] == 'g');
}

static void same_byte_new_producer_revokes_saved_dispatch(void) {
  const char *s =
      "lookup A; X=$?; Y=$X; false; case \"$Y\" in 0) create A;; esac";
  shell_act_entry_t e = clean;
  st_policy_t *a = shape("lookup *"), *b = shape("create *");
  sg_act_form_t forms[] = {{.shape = a, .flow_role = SG_ACT_PRODUCE, .key = 1},
                           {.shape = b, .flow_role = SG_ACT_CONSUME, .key = 1}};
  sg_act_flow_t flow = {.accepted = {{1}}, .keyed = true};
  sg_act_rule_t rule = {.forms = forms, .count = 2, .flow = &flow};
  e.saved_results = e.case_dispatch = flow.saved_dispatch = true;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "lookup A; X=$?; lookup A; case \"$X\" in 0) create A;; esac";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding ==
        SG_ACT_FLOW_DISPATCH);
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).witness.other_ordinal == 1);
  st_policy_free(a);
  st_policy_free(b);
}

static void literal_and_negated_zero_cannot_forge_saved_external_handler(void) {
  shell_act_entry_t e = clean;
  e.case_dispatch = e.saved_results = true;
  st_policy_t *a = shape("alpha"), *b = shape("beta");
  sg_effect_operand_bytes_t normal = {"0", 1};
  sg_act_handler_t h = {
      .subjects = &normal, .count = 1, .saved_external = true};
  sg_act_form_t forms[] = {{.shape = a}, {.shape = b, .handler = &h}};
  sg_act_rule_t rule = {.forms = forms, .count = 2, .check_handlers = true};
  const char *s = "f(){ alpha; }; f; X=$?; case $X in 0) beta;; esac";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "true; X=$?; case $X in 0) beta;; esac";
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).witness.finding ==
        SG_ACT_HANDLER);
  forms[0].raw = 7;
  s = "! alpha; X=$?; case $X in 0) beta;; esac";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding == SG_ACT_HANDLER);
  st_policy_free(a);
  st_policy_free(b);
}

static void handler_partition_observes_saved_status(void) {
  const char *s = "alpha; X=$?; true; case $X in 7) :;; esac";
  shell_act_entry_t e = clean;
  e.case_dispatch = e.saved_results = true;
  st_policy_t *p = shape("alpha");
  sg_act_form_t f = {.shape = p, .raw = 7};
  sg_act_outcomes_t mask = {{128}};
  unsigned at = (unsigned)(strstr(s, "case") - s);
  sg_act_rule_t rule = {.forms = &f,
                        .count = 1,
                        .check_handlers = true,
                        .required_case = FIELD(at, (unsigned)strlen(s) - at),
                        .required_statuses = &mask,
                        .saved_partition = true};
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_MISSING_HANDLER && got.prior_status == 7);
  f.raw = 0;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  f.alternative = true;
  f.other = 7;
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).witness.prior_status == 7);
  st_policy_free(p);
}

static void decimal_lengths_use_canonical_unsigned_bytes(void) {
  const char *s = "alpha; X=$?; (( ${#X} == 3 )) && beta; gamma; Y=$?; (( "
                  "${#Y} == 1 )) && after";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.saved_results = true;
  e.case_dispatch = true;
  e.extended_loops = true;
  seen.status[0] = 255;
  seen.status[2] = 0;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 4 && !r.status);
}

static void status_shift_handles_zero_and_failure_atomically(void) {
  const char *s = "f(){ alpha; X=$?; shift \"$X\" || beta \"$1\"; gamma; Y=$?; "
                  "shift \"$Y\"; after \"$1\"; }; f A B";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.saved_results = true;
  e.case_dispatch = true;
  e.extended_loops = true;
  seen.status[0] = 8;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 4 && seen.arg[1] == seen.arg[3] && s[seen.arg[3]] == 'A');
}

static void saved_transfer_traverses_two_loop_owners(void) {
  const char *s = "alpha; X=$?; for a in A B; do for b in C D; do beta; "
                  "continue \"$X\"; done; wrong; done; gamma";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.saved_results = true;
  e.case_dispatch = true;
  e.extended_loops = true;
  seen.status[0] = 2;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 4 && r.iterations == 4 && s[seen.head[3]] == 'g');
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
}

static void saved_predicates_preserve_numeric_string_and_error_results(void) {
  const char *s = "alpha; X=$?; beta; Y=$?; [ \"$X\" -gt \"$Y\" ] && gamma; "
                  "test \"$X\" != 012 && after; test \"$Y\" -eq bad";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.saved_results = true;
  e.case_dispatch = true;
  e.extended_loops = true;
  seen.status[0] = 12;
  seen.status[1] = 7;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 4 && r.status == 2);
}

static void immediate_status_test_is_not_a_saved_or_previous_guard(void) {
  const char *s = "alpha; if [ \"$?\" -eq 7 ]; then beta; test \"$?\" -gt 3 && "
                  "gamma; fi; test \"$?\" = \"${?}\"";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.saved_results = true;
  e.case_dispatch = true;
  e.extended_loops = true;
  seen.status[0] = 7;
  seen.status[1] = 4;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 3 && !r.status);
}

static void quoted_exit_and_return_forward_actual_status(void) {
  const char *s = "f(){ alpha; return \"$?\"; }; f; case $? in 11) beta; exit "
                  "\"$?\";; esac";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.saved_results = true;
  e.case_dispatch = true;
  e.extended_loops = true;
  seen.status[0] = 11;
  seen.status[1] = 7;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 2 && seen.forwarded[1] == 1 && r.explicit_exit &&
        r.status == 7);
}

static void arity_test_sees_each_shifted_root_and_function_count(void) {
  const char *s = "f(){ [ \"$#\" -eq 1 ] && alpha \"$1\"; }; while test \"$#\" "
                  "-gt 0; do f \"$1\"; shift; done; [ \"${#}\" = 0 ] && betaAB";
  unsigned n = 107;
  shell_source_span_t fields[] = {FIELD(107, 1), FIELD(108, 1)};
  shell_act_args_t initial = {fields, 2};
  shell_act_entry_t e = clean;
  e.positionals = &initial;
  e.bank_size = strlen(s);
  seen_t seen = {0};
  shell_act_report_t report = {0};
  e.extended_loops = e.saved_results = true;
  CHECK(shell_act_analyze(s, n, &e, observe, &seen, &report) == SHELL_DEP_OK);
  CHECK(seen.count == 3 && report.calls == 2 && report.iterations == 2 &&
        !report.status);
}

static void elif_suppresses_errexit_only_in_reached_guards(void) {
  const char *s =
      "set -e; if alpha; then wrong; elif beta; then wrong; elif true; then "
      "gamma; else wrong; fi; case $? in 0) after;; esac";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.saved_results = true;
  e.case_dispatch = true;
  e.extended_loops = true;
  seen.status[0] = 1;
  seen.status[1] = 7;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(!r.aborted && seen.count == 4 && seen.tested[0] && seen.tested[1] &&
        !seen.tested[2] && seen.forwarded[3] == 3);
}

static void pipeline_provenance_follows_rightmost_determining_stage(void) {
  const char *s = "alpha | beta | gamma; case $? in 7) after;; esac; ! alpha | "
                  "beta; case $? in 0) ok;; esac";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.saved_results = true;
  e.case_dispatch = true;
  e.extended_loops = true;
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  e.io = &io;
  e.foreground_pipes = e.pipefail = true;
  seen.status[0] = 7;
  seen.status[1] = 7;
  seen.status[4] = 5;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 7 && seen.forwarded[3] == 2 && !seen.forwarded[6] &&
        r.last_pipeline.selected == 1);
}

static void stage_selection_refuses_stale_and_out_of_range_evidence(void) {
  shell_act_pipeline_t run = {
      .identity = 4, .count = 3, .bytes = {11, 0, 9}, .requests = {0, 6, 7}};
  act_member_t v;
  CHECK(act_member(&run, true, 1, true, false, &v) == SHELL_DEP_OK &&
        v.stage == 3 && v.byte == 9 && v.source == 7);
  CHECK(act_member(&run, false, 1, false, false, &v) == SHELL_DEP_EUNMODELED &&
        v.source == 7);
  CHECK(act_member(&run, true, 4, false, false, &v) == SHELL_DEP_EUNMODELED);
  CHECK(act_member(&run, true, 1, false, true, &v) == SHELL_DEP_OK &&
        !v.source && v.byte == 3 && !v.stage);
}

static void stored_stage_survives_later_pipeline_and_copy(void) {
  const char *s = "alpha | beta; X=\"${PIPESTATUS[-2]}\"; Y=$X; gamma | after; "
                  "case \"$Y\" in 13) hit;; esac";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.saved_results = true;
  e.case_dispatch = true;
  e.extended_loops = true;
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  e.io = &io;
  e.foreground_pipes = true;
  seen.status[0] = 13;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 5 && seen.saved_group[4] == 1 &&
        seen.saved_member[4] == 1 && seen.captured[4] == 1 &&
        !seen.stage_source[4]);
  s = "alpha | beta; true; X=${PIPESTATUS[0]}";
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &(seen_t){0}, &r) ==
        SHELL_DEP_EUNMODELED);
}

static void stored_pipeline_handler_uses_original_key(void) {
  shell_act_entry_t e = clean;
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  e.io = &io;
  e.case_dispatch = e.saved_results = e.foreground_pipes = true;
  st_policy_t *a = shape("alpha *"), *b = shape("beta"), *c = shape("gamma *");
  sg_effect_operand_bytes_t subject = {"7", 1};
  sg_act_handler_t h = {.subjects = &subject,
                        .count = 1,
                        .member = 1,
                        .producer_key = true,
                        .saved_member = true};
  sg_act_form_t f[] = {{.shape = a, .raw = 7, .key = 1},
                       {.shape = b},
                       {.shape = c, .key = 1, .handler = &h}};
  sg_act_pipeline_rule_t pipe = {0};
  sg_act_rule_t rule = {
      .forms = f, .count = 3, .pipeline = &pipe, .check_handlers = true};
  const char *s = "alpha A | beta; X=${PIPESTATUS[0]}; alpha B | beta; case $X "
                  "in 7) gamma A;; esac";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "alpha A | beta; X=${PIPESTATUS[0]}; alpha B | beta; case $X in 7) gamma "
      "B;; esac";
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).witness.finding ==
        SG_ACT_HANDLER);
  st_policy_free(a);
  st_policy_free(b);
  st_policy_free(c);
}

static void pipeline_comparison_reads_same_group_twice(void) {
  const char *s =
      "alpha | beta; [ \"${PIPESTATUS[0]}\" -gt \"${PIPESTATUS[-1]}\" ] && "
      "gamma; alpha | beta; test \"${#PIPESTATUS[@]}\" = 2 && after";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.saved_results = true;
  e.case_dispatch = true;
  e.extended_loops = true;
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  e.io = &io;
  e.foreground_pipes = true;
  seen.status[0] = 7;
  seen.status[1] = 1;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 6 && r.pipelines == 2 && !r.status);
}

static void stage_return_bypasses_aggregate_and_preserves_ordinal(void) {
  const char *s =
      "f(){ alpha | beta; return \"${PIPESTATUS[0]}\"; }; f; case $? in 17) "
      "gamma;; esac; alpha | beta; exit \"${PIPESTATUS[-1]}\"";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.saved_results = true;
  e.case_dispatch = true;
  e.extended_loops = true;
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  e.io = &io;
  e.foreground_pipes = true;
  seen.status[0] = 17;
  seen.status[4] = 9;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 5 && seen.forwarded[2] == 1 && r.status == 9 &&
        r.explicit_exit);
}

static void decision_chain_inherits_negative_and_positive_guards(void) {
  const char *s =
      "f(){ gamma; }; if alpha; then wrong; elif beta; then f; fi; after";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.saved_results = true;
  e.case_dispatch = true;
  e.extended_loops = true;
  seen.status[0] = 7;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(r.decisions == 2 && seen.count == 4 && !seen.decision[0] &&
        seen.guard_source[1] == 1 && seen.guard_source[2] == 2 &&
        seen.outer_guard[2] == 1 && !seen.decision[3]);
}

static void each_iteration_gets_a_fresh_guard_owner(void) {
  const char *s = "until alpha; do beta; done; gamma";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.saved_results = true;
  e.case_dispatch = true;
  e.extended_loops = true;
  seen.status[0] = 7;
  seen.status[2] = 9;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 6 && r.decisions == 2 && seen.guard_source[1] == 1 &&
        seen.guard_source[3] == 3 && !seen.decision[2] && !seen.decision[4] &&
        !seen.decision[5]);
}

static void guard_source_cannot_be_substituted_by_constant_success(void) {
  const char *s = "f(){ lookup A; }; if f; then create A; fi";
  shell_act_entry_t e = clean;
  st_policy_t *a = shape("lookup *"), *b = shape("create *");
  sg_act_form_t forms[] = {{.shape = a, .flow_role = SG_ACT_PRODUCE, .key = 1},
                           {.shape = b, .flow_role = SG_ACT_CONSUME, .key = 1}};
  sg_act_flow_t flow = {.accepted = {{1}}, .keyed = true};
  sg_act_rule_t rule = {.forms = forms, .count = 2, .flow = &flow};
  flow.guarded = true;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "lookup A; if true; then create A; fi";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding ==
        SG_ACT_FLOW_DISPATCH);
  s = "lookup A; if lookup B; then create A; fi";
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).witness.finding ==
        SG_ACT_FLOW_DISPATCH);
  st_policy_free(a);
  st_policy_free(b);
}

static void targeted_guard_is_not_implicitly_the_innermost(void) {
  const char *s = "if lookup A; then if true; then create A; fi; fi";
  shell_act_entry_t e = clean;
  st_policy_t *a = shape("lookup *"), *b = shape("create *");
  sg_act_form_t forms[] = {{.shape = a, .flow_role = SG_ACT_PRODUCE, .key = 1},
                           {.shape = b, .flow_role = SG_ACT_CONSUME, .key = 1}};
  sg_act_flow_t flow = {.accepted = {{1}}, .keyed = true};
  sg_act_rule_t rule = {.forms = forms, .count = 2, .flow = &flow};
  flow.guarded = true;
  flow.guard_site = FIELD(0, (unsigned)strlen(s));
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "if lookup A; then if true; then create A; fi; fi";
  flow.guard_site = FIELD(0, 0);
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).witness.finding ==
        SG_ACT_FLOW_DISPATCH);
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding ==
        SG_ACT_FLOW_DISPATCH);
  flow.guard_site = FIELD(0, 3);
  st_policy_free(a);
  st_policy_free(b);
}

static void comparison_identity_is_not_the_boolean_status(void) {
  const char *s = "alpha; X=$?; true; if test \"$X\" -eq 7; then beta; fi; if "
                  "test \"$X\" -eq bad; then wrong; else gamma; fi";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.saved_results = true;
  e.case_dispatch = true;
  e.extended_loops = true;
  seen.status[0] = 7;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 3 && seen.compared[1] == 1 && !seen.guard_source[1] &&
        !seen.compared[2]);
}

static void consumer_requires_real_comparison_of_latest_lookup(void) {
  const char *s =
      "lookup A; X=$?; true; if test \"$X\" -eq 0; then create A; fi";
  shell_act_entry_t e = clean;
  st_policy_t *a = shape("lookup *"), *b = shape("create *");
  sg_act_form_t forms[] = {{.shape = a, .flow_role = SG_ACT_PRODUCE, .key = 1},
                           {.shape = b, .flow_role = SG_ACT_CONSUME, .key = 1}};
  sg_act_flow_t flow = {.accepted = {{1}}, .keyed = true};
  sg_act_rule_t rule = {.forms = forms, .count = 2, .flow = &flow};
  flow.compared = e.saved_results = e.extended_loops = true;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "lookup A; X=$?; lookup A; if test \"$X\" -eq 0; then create A; fi";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding ==
        SG_ACT_FLOW_DISPATCH);
  s = "lookup A; if test \"$?\" -ne 0; then :; else create A; fi";
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).witness.finding ==
        SG_ACT_FLOW_DISPATCH);
  flow.negative_side = true;
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  st_policy_free(a);
  st_policy_free(b);
}

static void selected_events_require_active_branch_not_prior_guard(void) {
  shell_act_entry_t e = clean;
  e.saved_results = e.extended_loops = true;
  st_policy_t *a = shape("probe *"), *b = shape("emit *");
  sg_act_form_t forms[] = {{.shape = a, .key = 1},
                           {.shape = b, .key = 1, .decision_event = true}};
  sg_act_branch_t branch = {0};
  sg_act_rule_t rule = {.forms = forms, .count = 2, .branch = &branch};
  const char *s = "if probe A; then :; else emit A; fi";
  sg_act_outcomes_t statuses = {{2}};
  branch.statuses = &statuses;
  forms[0].raw = 1;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "if probe A; then :; fi; emit A";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_BRANCH_SCOPE);
  forms[0].alternative = true;
  forms[0].other = 2;
  s = "if probe A; then :; else emit A; fi";
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).witness.finding ==
        SG_ACT_BRANCH_SCOPE);
  st_policy_free(a);
  st_policy_free(b);
}

static void negative_guard_needs_handler_even_when_else_is_absent(void) {
  shell_act_entry_t e = clean;
  e.saved_results = e.extended_loops = true;
  st_policy_t *a = shape("probe *"), *b = shape("emit *");
  sg_act_form_t forms[] = {{.shape = a, .key = 1},
                           {.shape = b, .key = 1, .decision_event = true}};
  sg_act_branch_t branch = {0};
  sg_act_rule_t rule = {.forms = forms, .count = 2, .branch = &branch};
  const char *s = "if probe A; then :; else emit A; fi";
  sg_act_outcomes_t statuses = {{8}};
  branch.statuses = &statuses;
  forms[0].raw = 3;
  branch.require_event = true;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "if probe A; then :; fi";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_BRANCH_MISSING);
  CHECK(got.prior_status == 3);
  s = "f(){ if probe A; then :; else return 7; fi; }; f";
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).witness.finding ==
        SG_ACT_BRANCH_MISSING);
  st_policy_free(a);
  st_policy_free(b);
}

static void handler_key_must_belong_to_guard_not_latest_nested_request(void) {
  shell_act_entry_t e = clean;
  e.saved_results = e.extended_loops = true;
  st_policy_t *a = shape("probe *"), *b = shape("emit *");
  sg_act_form_t forms[] = {{.shape = a, .key = 1},
                           {.shape = b, .key = 1, .decision_event = true}};
  sg_act_branch_t branch = {0};
  sg_act_rule_t rule = {.forms = forms, .count = 2, .branch = &branch};
  const char *s = "if probe A; then probe B; emit A; fi";
  branch.producer_key = true;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "if probe A; then probe B; emit B; fi";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_BRANCH_KEY);
  CHECK(got.other_ordinal == 0 && got.ordinal == 2);
  branch.comparison = true;
  s = "probe A; X=$?; if test \"$X\" = 0; then emit A; fi";
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  forms[0].key = 0;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_UNKNOWN);
  st_policy_free(a);
  st_policy_free(b);
}

static void comparison_true_does_not_authorize_all_nonzero_outcomes(void) {
  shell_act_entry_t e = clean;
  e.saved_results = e.extended_loops = true;
  st_policy_t *a = shape("probe *"), *b = shape("emit *");
  sg_act_form_t forms[] = {{.shape = a, .key = 1},
                           {.shape = b, .key = 1, .decision_event = true}};
  sg_act_branch_t branch = {0};
  sg_act_rule_t rule = {.forms = forms, .count = 2, .branch = &branch};
  const char *s = "probe A; if [ \"$?\" -ne 0 ]; then emit A; fi";
  sg_act_outcomes_t source = {{2}}, positive = {{1}};
  forms[0].raw = 1;
  branch.comparison = true;
  branch.source_statuses = &source;
  branch.statuses = &positive;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "probe A; if [ \"$?\" -ne 0 ]; then emit A; fi";
  forms[0].raw = 2;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_BRANCH_SCOPE);
  forms[0].alternative = true;
  forms[0].other = 1;
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).witness.finding ==
        SG_ACT_BRANCH_SCOPE);
  st_policy_free(a);
  st_policy_free(b);
}

static void failed_handler_can_retry_but_not_double_credit(void) {
  shell_act_entry_t e = clean;
  e.saved_results = e.extended_loops = true;
  st_policy_t *a = shape("probe *"), *b = shape("emit *");
  sg_act_form_t forms[] = {{.shape = a, .key = 1},
                           {.shape = b, .key = 1, .decision_event = true}};
  sg_act_branch_t branch = {0};
  sg_act_rule_t rule = {.forms = forms, .count = 2, .branch = &branch};
  const char *s = "if probe A; then emit A; fi";
  branch.require_event = branch.successful = true;
  branch.limit_attempts = true;
  branch.attempts = 1;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "if probe A; then emit A || emit A; fi";
  forms[1].raw = 1;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_BRANCH_LIMIT);
  CHECK(got.ordinal == 2);
  branch.attempts = 2;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding ==
        SG_ACT_BRANCH_MISSING);
  forms[1].alternative = true;
  forms[1].other = 0;
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).witness.finding ==
        SG_ACT_BRANCH_MISSING);
  st_policy_free(a);
  st_policy_free(b);
}

static void branch_failure_transfer_rejects_literal_and_masked_exits(void) {
  shell_act_entry_t e = clean;
  e.saved_results = e.extended_loops = true;
  st_policy_t *a = shape("probe *"), *b = shape("emit *");
  sg_act_form_t forms[] = {{.shape = a, .key = 1},
                           {.shape = b, .key = 1, .decision_event = true}};
  sg_act_branch_t branch = {0};
  sg_act_rule_t rule = {.forms = forms, .count = 2, .branch = &branch};
  const char *s = "f(){ if probe A; then emit A; return; fi; }; f";
  branch.require_event = branch.propagate_failure = true;
  forms[1].raw = 7;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "f(){ if probe A; then emit A; return 7; fi; }; f";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_BRANCH_MISSING);
  s = "if probe A; then emit A; X=$?; true; exit \"$X\"; fi";
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "if probe A; then emit A; true; fi";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding ==
        SG_ACT_BRANCH_MISSING);
  st_policy_free(a);
  st_policy_free(b);
}

static void sparse_cells_preserve_order_and_replacement(void) {
  act_array_t map = {0};
  const char *s = "10 2 0 04 4294967296 X Y";
  CHECK(act_array_put(&map, s, FIELD(0, 2), FIELD(21, 1)) == SHELL_DEP_OK);
  CHECK(act_array_put(&map, s, FIELD(3, 1), FIELD(23, 1)) == SHELL_DEP_OK);
  CHECK(map.count == 2 && map.cells[0].number == 2 &&
        map.cells[1].number == 10);
  CHECK(act_array_put(&map, s, FIELD(3, 1), FIELD(23, 0)) == SHELL_DEP_OK &&
        map.count == 2 && !map.cells[0].value.length);
  CHECK(act_array_put(&map, s, FIELD(7, 2), FIELD(0, 1)) ==
        SHELL_DEP_EUNMODELED);
  CHECK(act_array_put(&map, s, FIELD(10, 10), FIELD(0, 1)) ==
        SHELL_DEP_EUNMODELED);
  CHECK(act_array_put(&map, s, FIELD(5, 1), FIELD(0, 1)) == SHELL_DEP_OK &&
        map.cells[0].number == 0 && map.count == 3);
}

static void sparse_negative_offsets_count_holes(void) {
  const char *s = "2 5 -1 -2 -7 0 A B";
  act_array_t a = {0};
  CHECK(act_array_put(&a, s, FIELD(0, 1), FIELD(15, 1)) == SHELL_DEP_OK);
  CHECK(act_array_put(&a, s, FIELD(2, 1), FIELD(17, 1)) == SHELL_DEP_OK);
  const act_cell_t *v = NULL;
  CHECK(act_array_find(&a, s, FIELD(4, 2), &v) == SHELL_DEP_OK && v &&
        v->number == 5);
  CHECK(act_array_find(&a, s, FIELD(7, 2), &v) == SHELL_DEP_OK && !v);
  CHECK(act_array_find(&a, s, FIELD(10, 2), &v) == SHELL_DEP_EUNMODELED);
  CHECK(act_array_find(&a, s, FIELD(13, 1), &v) == SHELL_DEP_OK && !v);
}

static void indexed_storage_cannot_be_coerced_to_scalar(void) {
  const char *s = "A 9 2 B C i 5 0";
  act_array_t map = {0};
  act_jobs_t jobs = {0};
  CHECK(act_array_put(&map, s, FIELD(2, 1), FIELD(6, 1)) == SHELL_DEP_OK &&
        act_array_put(&map, s, FIELD(4, 1), FIELD(8, 1)) == SHELL_DEP_OK);
  CHECK(act_array_install(&jobs, s, FIELD(0, 1), &map) == SHELL_DEP_OK);
  CHECK(jobs.array_count == 1 && jobs.arrays[0].count == 2);
  map.count = 0;
  CHECK(act_store(&jobs, s, (act_binding_t){.name = FIELD(0, 1)}) ==
        SHELL_DEP_EUNMODELED);
  CHECK(act_export(&jobs, s, FIELD(0, 1), true) == SHELL_DEP_EUNMODELED);
  CHECK(jobs.arrays[0].count == 2);
  CHECK(act_array_install(&jobs, s, FIELD(0, 1), &map) == SHELL_DEP_OK &&
        jobs.array_count == 1 && jobs.arrays[0].count == 0);
}

static void mixed_array_expansion_projects_populated_indices_only(void) {
  const char *s = "A 9 2 B C i 5 0";
  act_array_t map = {0};
  act_jobs_t jobs = {0};
  CHECK(act_array_put(&map, s, FIELD(2, 1), FIELD(6, 1)) == SHELL_DEP_OK &&
        act_array_put(&map, s, FIELD(4, 1), FIELD(8, 1)) == SHELL_DEP_OK);
  CHECK(act_array_install(&jobs, s, FIELD(0, 1), &map) == SHELL_DEP_OK);
  act_word_t v[] = {{.role = ACT_KEYS, .bytes = FIELD(0, 1)},
                    {.role = ACT_LITERAL, .bytes = FIELD(0, 1)},
                    {.role = ACT_VALUES, .bytes = FIELD(0, 1)}};
  act_values_t out;
  CHECK(act_expand_bound(&jobs, s, v, 3, (shell_act_args_t){0}, NULL, &out) ==
            SHELL_DEP_OK &&
        out.count == 5 && out.fields[0].start == 4 &&
        out.fields[3].start == 8 && out.fields[4].start == 6);
  jobs.arrays[0].count = 0;
  CHECK(act_expand_bound(&jobs, s, v, 3, (shell_act_args_t){0}, NULL, &out) ==
            SHELL_DEP_OK &&
        out.count == 1);
}

static void dynamic_subscripts_are_checked_decimal_values(void) {
  const char *s = "A 9 2 B C i 5 0";
  act_array_t map = {0};
  act_jobs_t jobs = {0};
  CHECK(act_array_put(&map, s, FIELD(2, 1), FIELD(6, 1)) == SHELL_DEP_OK &&
        act_array_put(&map, s, FIELD(4, 1), FIELD(8, 1)) == SHELL_DEP_OK);
  CHECK(act_array_install(&jobs, s, FIELD(0, 1), &map) == SHELL_DEP_OK);
  act_word_t w = {.role = ACT_ELEMENT,
                  .bytes = FIELD(0, 1),
                  .other = ACT_NAMED,
                  .fallback = FIELD(10, 1)};
  act_values_t out;
  CHECK(act_store(&jobs, s,
                  (act_binding_t){.name = w.fallback, .value = FIELD(4, 1)}) ==
        SHELL_DEP_OK);
  CHECK(act_expand_bound(&jobs, s, &w, 1, (shell_act_args_t){0}, NULL, &out) ==
            SHELL_DEP_OK &&
        out.fields[0].start == 8);
  jobs.saved[1].value = FIELD(12, 1);
  CHECK(act_expand_bound(&jobs, s, &w, 1, (shell_act_args_t){0}, NULL, &out) ==
            SHELL_DEP_OK &&
        out.count == 1 && !out.fields[0].length);
  jobs.saved[1].value = FIELD(6, 1);
  CHECK(act_expand_bound(&jobs, s, &w, 1, (shell_act_args_t){0}, NULL, &out) ==
        SHELL_DEP_EUNMODELED);
}

static void array_replacement_reads_old_values_and_commits_as_unit(void) {
  const char *s = "A 9 2 B C i 5 0";
  act_array_t map = {0};
  act_jobs_t jobs = {0};
  CHECK(act_array_put(&map, s, FIELD(2, 1), FIELD(6, 1)) == SHELL_DEP_OK &&
        act_array_put(&map, s, FIELD(4, 1), FIELD(8, 1)) == SHELL_DEP_OK);
  CHECK(act_array_install(&jobs, s, FIELD(0, 1), &map) == SHELL_DEP_OK);
  act_program_t p = {
      .source = s,
      .words = {
          {.bytes = FIELD(14, 1)},
          {.role = ACT_ELEMENT, .bytes = FIELD(0, 1), .fallback = FIELD(4, 1)},
          {.bytes = FIELD(12, 1)},
          {.role = ACT_INDEX, .index = 1}}};
  act_op_t op = {.kind = ACT_ARRAY_BUILD, .head = FIELD(0, 1), .count = 2};
  CHECK(act_array_build(&jobs, &p, &op, (shell_act_args_t){0}, NULL, 0) ==
        SHELL_DEP_EUNMODELED);
  CHECK(jobs.arrays[0].cells[0].number == 2);
  shell_source_span_t arg = FIELD(6, 1);
  CHECK(act_array_build(&jobs, &p, &op, (shell_act_args_t){&arg, 1}, NULL, 0) ==
        SHELL_DEP_OK);
  CHECK(jobs.arrays[0].cells[0].number == 0 &&
        jobs.arrays[0].cells[0].value.start == 8 &&
        jobs.arrays[0].cells[1].number == 5);
}

static void indexed_initializer_requires_a_complete_bounded_plan(void) {
  const char *s = "jobs=([9]=z [2]=\"two words\" [0]=)";
  act_program_t p = {.source = s};
  unsigned after = 0;
  CHECK(act_array_compile(&p, 0, (unsigned)strlen(s), ACT_ALWAYS, &after) ==
            SHELL_DEP_OK &&
        after == strlen(s) && p.count == 1 && p.used == 6 &&
        p.ops[0].count == 3 && p.words[3].bytes.length == 9 &&
        !p.words[5].bytes.length);
  s = "A=([02]=a)";
  p = (act_program_t){.source = s};
  CHECK(act_array_compile(&p, 0, (unsigned)strlen(s), ACT_ALWAYS, &after) ==
            SHELL_DEP_EUNMODELED &&
        !p.count && !p.used);
}

static void indexed_vectors_are_opt_in_and_do_not_create_phantom_fields(void) {
  const char *s = "jobs=([9]=b [2]=a [3]=); alpha \"${!jobs[@]}\"; beta "
                  "\"${jobs[@]}\"; jobs=(); gamma \"${jobs[@]}\"";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.indexed_arrays = true;
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 3 && seen.fields[0] == 3 && s[seen.arg[0]] == '2' &&
        seen.fields[1] == 3 && s[seen.arg[1]] == 'a' && !seen.fields[2]);
  e.indexed_arrays = false;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &(seen_t){0}, &r) ==
        SHELL_DEP_EUNMODELED);
}

static void quoted_hole_is_one_empty_argument_not_a_missing_word(void) {
  const char *s = "A=([2]=a [5]=b); i=5; alpha \"${A[i]}\"; beta \"${A[-1]}\"; "
                  "gamma \"${A[1]}\" tail";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.indexed_arrays = true;
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 3 && seen.arg[0] == seen.arg[1] &&
        s[seen.arg[1]] == 'b' && seen.fields[2] == 2 && !r.status);
  s = "A=([2]=a); i=02; alpha \"${A[i]}\"";
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &(seen_t){0}, &r) ==
        SHELL_DEP_EUNMODELED);
}

static void sparse_dispatch_visits_only_defined_indices(void) {
  const char *s = "jobs=([2]=a [5]=b); for i in \"${!jobs[@]}\"; do dispatch "
                  "\"${jobs[i]}\"; jobs=([5]=c [7]=d); done; for v in "
                  "\"${jobs[@]}\"; do alpha \"$v\"; done";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.indexed_arrays = true;
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(r.iterations == 4 && seen.count == 4 && s[seen.arg[0]] == 'a' &&
        s[seen.arg[1]] == 'c' && s[seen.arg[3]] == 'd' &&
        s[seen.item[1]] == '5');
}

static void index_parameters_keep_their_own_invocation(void) {
  const char *s = "f(){ alpha \"${A[$1]}\"; shift; beta \"${A[${1}]}\"; }; "
                  "A=([3]=x [9]=y); i=3; f 9 3; gamma \"${A[$i]}\"";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.indexed_arrays = true;
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 3 && seen.arg[1] == seen.arg[2] &&
        s[seen.arg[0]] == 'y' && s[seen.arg[2]] == 'x');
}

static void element_assignment_freezes_supplier_across_replacement(void) {
  const char *s =
      "f(){ local X=\"${A[2]}\"; A=([2]=new); alpha \"$X\"; }; A=([2]=old); "
      "X=outer; export V=\"${A[2]}\"; f; beta \"$X\"; gamma \"$V\"";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.indexed_arrays = true;
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 3 && seen.arg[0] == seen.arg[2] &&
        !memcmp(s + seen.arg[1], "outer", 5) &&
        !memcmp(s + seen.arg[0], "old", 3));
}

static void parallel_assignment_reads_original_sparse_domain(void) {
  const char *s =
      "f(){ A=([2]=\"${A[5]}\" [5]=\"${A[2]}\" [8]=\"$1\"); }; A=([2]=a "
      "[5]=b); f c; for x in \"${A[@]}\"; do alpha \"$x\"; done";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.indexed_arrays = true;
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 3 && s[seen.arg[0]] == 'b' && s[seen.arg[1]] == 'a' &&
        s[seen.arg[2]] == 'c');
  {
    const char *s = "X=; A=([1]=\"${X:-ok}\"); alpha \"${A[1]}\"";
    shell_act_entry_t e = clean;
    seen_t seen = {0};
    shell_act_report_t r = {0};
    e.indexed_arrays = true;
    e.extended_loops = true;
    e.parameter_choices = true;
    CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
          SHELL_DEP_OK);
    CHECK(seen.count == 1 && !memcmp(s + seen.arg[0], "ok", 2));
  }
}

static void indexed_update_preserves_other_cells_and_negative_aliases(void) {
  const char *s = "A[2]=a; A[9]=z; i=2; A[i]=b; A[-1]=\"${A[2]}\"; for x in "
                  "\"${A[@]}\"; do alpha \"$x\"; done";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.indexed_arrays = true;
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 2 && seen.arg[0] == seen.arg[1] && s[seen.arg[0]] == 'b');
}

static void unset_changes_the_live_maximum_not_existing_snapshots(void) {
  const char *s = "A=([2]=a [9]=b); unset -v 'A[9]'; unset -v 'A[5]'; alpha "
                  "\"${A[-1]}\"; beta \"${!A[@]}\"";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.indexed_arrays = true;
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 2 && s[seen.arg[0]] == 'a' && seen.fields[1] == 1 &&
        s[seen.arg[1]] == '2');
}

static void whole_array_unset_preserves_unrelated_slot_handles(void) {
  const char *s = "A[2]=a; B[5]=b; unset -v A; A[7]=c; alpha \"${B[5]}\"; beta "
                  "\"${!A[@]}\"; gamma \"${A[7]}\"";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.indexed_arrays = true;
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 3 && s[seen.arg[0]] == 'b' && s[seen.arg[1]] == '7' &&
        s[seen.arg[2]] == 'c');
}

static void case_element_is_frozen_across_arm_updates(void) {
  const char *s = "A[2]=yes; case \"${A[2]}\" in yes) A[2]=no;;& yes) alpha "
                  "\"${A[2]}\";; esac; case \"${A[5]}\" in \"\") beta;; esac";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.indexed_arrays = true;
  e.extended_loops = true;
  e.case_dispatch = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 2 && !memcmp(s + seen.arg[0], "no", 2) && r.arms == 3);
}

static void array_presence_does_not_use_element_truthiness(void) {
  const char *s = "A=([2]= [7]=data); i=2; [ -v 'A[i]' ] && alpha; test -v "
                  "'A[0]' || beta; unset -v 'A[2]'; test -v 'A[i]' || gamma";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.indexed_arrays = true;
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 3 && !r.status && s[seen.head[1]] == 'b');
}

static void sparse_cardinality_tracks_holes_and_empty_cells(void) {
  const char *s = "A=([2]= [9999]=b); if [ \"${#A[@]}\" -eq 2 ]; then alpha; "
                  "fi; A=(); case \"${#A[*]}\" in 0) beta;; esac";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.indexed_arrays = true;
  e.extended_loops = true;
  e.case_dispatch = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 2 && !r.status && !seen.captured[1]);
}

static void
array_slice_uses_subscripts_for_offset_and_members_for_length(void) {
  const char *s = "A=([2]=a [5]=b [8]=c); alpha \"${A[@]:3:2}\"; beta "
                  "\"${A[@]:5:0}\"; gamma \"${A[@]:9}\"";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.indexed_arrays = true;
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 3 && seen.fields[0] == 2 && s[seen.arg[0]] == 'b' &&
        !seen.fields[1] && !seen.fields[2]);
}

static void negative_sparse_slices_recompute_after_deletion(void) {
  const char *s = "A=([2]=a [9]=b); alpha \"${A[@]: -4}\"; unset -v 'A[9]'; "
                  "beta \"${A[@]: -4}\"; gamma \"${A[@]: -1:2}\"";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.indexed_arrays = true;
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 3 && seen.fields[0] == 1 && !seen.fields[1] &&
        seen.fields[2] == 1 && s[seen.arg[2]] == 'a');
}

static void indexed_transfer_counts_do_not_reparse_shell_code(void) {
  const char *s = "f(){ shift \"${A[1]}\"; alpha \"$1\"; return \"${A[2]}\"; "
                  "}; A=([1]=1 [2]=9); f a b || beta; exit \"${A[2]}\"";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.indexed_arrays = true;
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 2 && s[seen.arg[0]] == 'b' && r.status == 9 &&
        r.explicit_exit);
  s = "A[1]=bad; exit \"${A[1]}\"";
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &(seen_t){0}, &r) ==
        SHELL_DEP_EUNMODELED);
}

static void quoted_array_pattern_is_literal_and_reloaded_on_retest(void) {
  const char *s = "A[2]=\"*\"; case yes in \"${A[2]}\") wrong;; yes) "
                  "A[2]=yes;;& \"${A[2]}\") alpha;; esac";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.indexed_arrays = true;
  e.extended_loops = true;
  e.case_dispatch = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 1 && r.arms == 2 && s[seen.head[0]] == 'a');
}

static void indexed_setup_fails_before_invocation_and_restores_handles(void) {
  const char *s = "A=([2]=out [5]=bad); { alpha; } >\"${A[2]}\"; wrong "
                  ">\"${A[5]}\" || beta";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.indexed_arrays = true;
  e.extended_loops = true;
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  e.io = &io;
  e.brace_groups = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(r.opens == 2 && r.setup_failures == 1 && seen.count == 2 &&
        seen.out_fd[0] == 11 && seen.out_fd[1] == 2);
}

static void indexed_choices_preserve_empty_versus_absent_branches(void) {
  const char *s = "A[2]=; alpha \"${A[2]-keep}\"; beta \"${A[2]:-use}\"; gamma "
                  "\"${A[1]-hole}\"; after \"${A[2]+yes}\"";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.indexed_arrays = true;
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 4 && s[seen.arg[0]] != 'k' &&
        !memcmp(s + seen.arg[1], "use", 3) &&
        !memcmp(s + seen.arg[2], "hole", 4) &&
        !memcmp(s + seen.arg[3], "yes", 3));
}

static void array_iteration_context_is_a_snapshot_not_a_live_lookup(void) {
  const char *s =
      "A=([2]=a [8]=b); for k in \"${!A[@]}\"; do A[8]=z; alpha \"${A[k]}\"; "
      "done; for x in \"${A[@]:3}\"; do beta \"$x\"; done";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.indexed_arrays = true;
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 3 && s[seen.map_value[1]] == 'b' &&
        s[seen.arg[1]] == 'z' && seen.population[2] == 2 &&
        s[seen.map_key[2]] == '8');
}

static void dispatch_must_use_the_value_paired_with_the_visited_key(void) {
  const char *s =
      "A=([2]=a [5]=b); for i in \"${!A[@]}\"; do emit \"${A[i]}\"; done";
  shell_act_entry_t e = clean;
  e.indexed_arrays = e.extended_loops = true;
  st_policy_t *p = shape("emit *");
  sg_act_form_t f = {.shape = p, .pass_event = true, .key = 1};
  sg_act_pass_t pass = {.minimum = 1, .exclusive = true};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .pass = &pass};
  unsigned at = (unsigned)(strstr(s, "for ") - s);
  pass.site = FIELD(at, (unsigned)strlen(s) - at);
  pass.element_field = 1;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "A=([2]=a [5]=b); for i in \"${!A[@]}\"; do A[5]=a; emit \"${A[i]}\"; "
      "done";
  at = (unsigned)(strstr(s, "for ") - s);
  pass.site = FIELD(at, (unsigned)strlen(s) - at);
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_PASS_ELEMENT);
  CHECK(got.pass_id == 2 && got.ordinal == 1);
  st_policy_free(p);
}

static void same_bytes_cannot_exchange_array_owners(void) {
  const char *s = "A=([2]=x [5]=x); for i in \"${!A[@]}\"; do emit \"$i\" "
                  "\"${A[i]}\"; done";
  shell_act_entry_t e = clean;
  e.indexed_arrays = e.extended_loops = true;
  st_policy_t *p = shape("emit * *");
  sg_act_form_t f = {.shape = p, .pass_event = true, .key = 1};
  sg_act_pass_t pass = {.minimum = 1, .exclusive = true};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .pass = &pass};
  unsigned at = (unsigned)(strstr(s, "for ") - s);
  pass.site = FIELD(at, (unsigned)strlen(s) - at);
  pass.subscript_field = 1;
  pass.element_field = 2;
  pass.cell_origin = true;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "A=([2]=x [5]=x); for i in \"${!A[@]}\"; do emit \"$i\" \"${A[2]}\"; "
      "done";
  at = (unsigned)(strstr(s, "for ") - s);
  pass.site = FIELD(at, (unsigned)strlen(s) - at);
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_PASS_ELEMENT);
  CHECK(got.pass_id == 2);
  pass.cell_origin = false;
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  st_policy_free(p);
}

static void complete_array_policy_cannot_be_vacuous_on_omitted_slots(void) {
  const char *s = "A=([2]=a [9]=b); for x in \"${A[@]}\"; do emit \"$x\"; done";
  shell_act_entry_t e = clean;
  e.indexed_arrays = e.extended_loops = true;
  st_policy_t *p = shape("emit *");
  sg_act_form_t f = {.shape = p, .pass_event = true, .key = 1};
  sg_act_pass_t pass = {.minimum = 1, .exclusive = true};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .pass = &pass};
  unsigned at = (unsigned)(strstr(s, "for ") - s);
  pass.site = FIELD(at, (unsigned)strlen(s) - at);
  pass.whole_array = (sg_effect_operand_bytes_t){"A", 1};
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "A=([2]=a [9]=b); for x in \"${A[@]:12}\"; do emit \"$x\"; done";
  at = (unsigned)(strstr(s, "for ") - s);
  pass.site = FIELD(at, (unsigned)strlen(s) - at);
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_PASS_DOMAIN);
  s = "A=([2]=a [9]=b); for x in \"${A[@]}\"; do emit \"$x\"; break; done";
  pass.site.length = (unsigned)strlen(s) - at;
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).witness.finding ==
        SG_ACT_PASS_DOMAIN);
  st_policy_free(p);
}

static void array_generation_is_per_cell_not_per_name(void) {
  const char *s = "A=([2]=x [5]=y); for i in \"${!A[@]}\"; do A[9]=z; alpha; "
                  "A[i]=\"${A[i]}\"; beta; done";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.indexed_arrays = true;
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 4 && seen.live_cell[0] && !seen.live_cell[1] &&
        seen.live_cell[2] && !seen.live_cell[3]);
}

static void stale_equal_cell_cannot_authorize_dispatch(void) {
  const char *s = "f(){ emit \"${A[i]}\"; }; A[2]=x; for i in \"${!A[@]}\"; do "
                  "( A[i]=x ); f; done";
  shell_act_entry_t e = clean;
  e.indexed_arrays = e.extended_loops = true;
  st_policy_t *p = shape("emit *");
  sg_act_form_t f = {.shape = p, .pass_event = true, .key = 1};
  sg_act_pass_t pass = {.minimum = 1, .exclusive = true};
  sg_act_rule_t rule = {.forms = &f, .count = 1, .pass = &pass};
  unsigned at = (unsigned)(strstr(s, "for ") - s);
  pass.site = FIELD(at, (unsigned)strlen(s) - at);
  e.subshells = true;
  pass.current_cell = true;
  pass.element_field = 1;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "f(){ emit \"${A[i]}\"; }; A[2]=x; for i in \"${!A[@]}\"; do "
      "A[i]=\"${A[i]}\"; f; done";
  at = (unsigned)(strstr(s, "for ") - s);
  pass.site = FIELD(at, (unsigned)strlen(s) - at);
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_PASS_STALE);
  CHECK(got.pass_id == 1);
  st_policy_free(p);
}

static void local_array_shadows_for_descendants_and_unwinds_on_return(void) {
  const char *s = "g(){ A[2]=inner; }; f(){ local -a A=([2]=x); g; alpha "
                  "\"${A[2]}\"; return 7; }; A[2]=outer; f || beta \"${A[2]}\"";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.indexed_arrays = true;
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 2 && !memcmp(s + seen.arg[0], "inner", 5) &&
        !memcmp(s + seen.arg[1], "outer", 5));
}

static void arithmetic_array_guard_reloads_after_each_removal(void) {
  const char *s =
      "A=([2]=a [9]=b); while (( ${#A[@]} )); do alpha \"${A[-1]}\"; unset -v "
      "'A[-1]'; done; (( ${#A[@]} == 0 )) && beta";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.indexed_arrays = true;
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 3 && r.guard_visits == 3 && s[seen.arg[0]] == 'b' &&
        s[seen.arg[1]] == 'a' && !r.status);
}

static void element_length_preserves_locale_uncertainty(void) {
  const char *s =
      "A[2]=\"å\"; i=2; (( ${#A[i]} == 1 )) && alpha; (( ${#A[3]} )) || beta";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.indexed_arrays = true;
  e.extended_loops = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_UTF8;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 2 && !r.status);
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_EITHER;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &(seen_t){0}, &r) ==
        SHELL_DEP_EUNMODELED);
}

static void array_source_selection_keeps_version_and_temporary_argument(void) {
  const char *s = "A[2]=/i; B=([1]=a [3]=b); . \"${A[2]}\" \"${B[@]}\"/ialpha "
                  "\"$2\"; return 7";
  unsigned n = 47;
  shell_act_file_t file = {FIELD(n, 2), FIELD(n + 2, 20), 23, 42};
  shell_act_entry_t e = clean;
  e.subshells = true;
  e.files = &file;
  e.file_count = 1;
  e.bank_size = strlen(s);
  e.indexed_arrays = true;
  seen_t seen = {0};
  shell_act_report_t r;
  CHECK(shell_act_analyze(s, n, &e, observe, &seen, &r) == SHELL_DEP_OK);
  CHECK(seen.count == 1 && r.status == 7 && r.read_set == 1 &&
        s[seen.arg[0]] == 'b');
  st_policy_t *p = shape("alpha b");
  sg_act_form_t f = {.shape = p};
  sg_act_version_t allow = {23, 42};
  sg_act_rule_t rule = {.forms = &f,
                        .count = 1,
                        .check_sources = true,
                        .versions = &allow,
                        .version_count = 1};
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_NO_MATCH);
  allow.version++;
  CHECK(sg_act_evaluate(s, n, &e, &rule).finding == SG_ACT_SOURCE_VERSION);
  st_policy_free(p);
}

static void indexed_search_distinguishes_temporary_and_restored_paths(void) {
  const char *s = "f(){ local PATH=\"${A[2]}\"; tool; }; A=([1]=/a [2]=/b); "
                  "PATH=\"${A[1]}\"; f; tool; PATH=\"${A[2]}\" tool; tool";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.indexed_arrays = true;
  e.extended_loops = true;
  shell_act_candidate_t table[] = {{"/a/tool", 7, 11}, {"/b/tool", 7, 22}};
  shell_act_search_t search = {
      .candidates = table, .count = 2, .path = "/a", .length = 2};
  e.search = &search;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 4 && seen.executables[0] == 22 &&
        seen.executables[1] == 11 && seen.executables[2] == 22 &&
        seen.executables[3] == 11);
}

static void indexed_append_preserves_untouched_cell_versions(void) {
  const char *s = "A=([2]=a [9]=b); for k in \"${!A[@]}\"; do A+=([9]=z "
                  "[5]=y); alpha \"${A[k]}\"; done; beta \"${A[@]}\"";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.indexed_arrays = true;
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 3 && seen.live_cell[0] && !seen.live_cell[1] &&
        s[seen.arg[0]] == 'a' && s[seen.arg[1]] == 'z' && seen.fields[2] == 3);
}

static void acknowledging_the_maximum_is_not_prefix_coverage(void) {
  const char *s = "handle 3 && handle 1 && ack 1123";
  unsigned n = 29;
  shell_source_span_t rows[] = {FIELD(n + 0, 1), FIELD(n + 1, 1),
                                FIELD(n + 2, 1)};
  shell_act_args_t initial = {rows, 3};
  shell_act_entry_t e = clean;
  e.indexed_arrays = e.extended_loops = true;
  e.positionals = &initial;
  e.bank_size = strlen(s);
  st_policy_t *work = shape("handle *"), *end = shape("ack *");
  sg_act_form_t f[] = {
      {.shape = work, .key = 1, .input_event = true},
      {.shape = end, .key = 1, .checkpoint = SG_ACT_CHECK_ACK}};
  sg_act_input_t input = {.success_only = true};
  sg_act_rule_t rule = {.forms = f, .count = 2, .input = &input};
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "handle 3 && handle 1 && ack 3123";
  n = 29;
  e.bank_size = strlen(s);
  for (unsigned j = 0; j < initial.count; ++j)
    rows[j].start = n + j;

  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_INPUT_GAP);
  CHECK(got.input_mask == 5 && got.gap_field == 2 && !got.retired_mask &&
        got.ordinal == 2);
  f[1].raw = 7;
  CHECK(sg_act_paths(s, n, &e, &rule).witness.finding == SG_ACT_INPUT_GAP);
  st_policy_free(work);
  st_policy_free(end);
}

static void late_duplicate_post_cannot_repair_premature_reconciliation(void) {
  const char *s = "handle A; handle B; handle A; reconcileAAB";
  unsigned n = 39;
  shell_source_span_t rows[] = {FIELD(n + 0, 1), FIELD(n + 1, 1),
                                FIELD(n + 2, 1)};
  shell_act_args_t initial = {rows, 3};
  shell_act_entry_t e = clean;
  e.indexed_arrays = e.extended_loops = true;
  e.positionals = &initial;
  e.bank_size = strlen(s);
  st_policy_t *work = shape("handle *"), *end = shape("reconcile");
  sg_act_form_t f[] = {
      {.shape = work, .key = 1, .input_event = true},
      {.shape = end, .key = 0, .checkpoint = SG_ACT_CHECK_SEAL}};
  sg_act_input_t input = {.success_only = true};
  sg_act_rule_t rule = {.forms = f, .count = 2, .input = &input};
  input.unique = input.complete = true;
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "handle A; handle B; reconcile; handle AAAB";
  n = 39;
  e.bank_size = strlen(s);
  for (unsigned j = 0; j < initial.count; ++j)
    rows[j].start = n + j;

  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_INPUT_GAP);
  CHECK(got.gap_field == 2 && got.input_mask == 7 && got.ordinal == 2);
  st_policy_free(work);
  st_policy_free(end);
}

static void successful_ack_cannot_roll_back_to_a_shorter_prefix(void) {
  const char *s = "handle 1; handle 2; ack 1; ack 2123";
  unsigned n = 32;
  shell_source_span_t rows[] = {FIELD(n + 0, 1), FIELD(n + 1, 1),
                                FIELD(n + 2, 1)};
  shell_act_args_t initial = {rows, 3};
  shell_act_entry_t e = clean;
  e.indexed_arrays = e.extended_loops = true;
  e.positionals = &initial;
  e.bank_size = strlen(s);
  st_policy_t *work = shape("handle *"), *end = shape("ack *");
  sg_act_form_t f[] = {
      {.shape = work, .key = 1, .input_event = true},
      {.shape = end, .key = 1, .checkpoint = SG_ACT_CHECK_ACK}};
  sg_act_input_t input = {.success_only = true};
  sg_act_rule_t rule = {.forms = f, .count = 2, .input = &input};
  input.advancing = true;
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "handle 1; handle 2; ack 2; ack 1123";
  n = 32;
  e.bank_size = strlen(s);
  for (unsigned j = 0; j < initial.count; ++j)
    rows[j].start = n + j;

  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_INPUT_ROLLBACK);
  CHECK(got.retired_mask == 3);
  f[1].raw = 9;
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_NO_MATCH);
  st_policy_free(work);
  st_policy_free(end);
}

static void
unacknowledged_success_survives_early_exit_but_not_a_hole_above_it(void) {
  const char *s = "handle 3; handle 1; ack 1; exit 7123";
  unsigned n = 33;
  shell_source_span_t rows[] = {FIELD(n + 0, 1), FIELD(n + 1, 1),
                                FIELD(n + 2, 1)};
  shell_act_args_t initial = {rows, 3};
  shell_act_entry_t e = clean;
  e.indexed_arrays = e.extended_loops = true;
  e.positionals = &initial;
  e.bank_size = strlen(s);
  st_policy_t *work = shape("handle *"), *end = shape("ack *");
  sg_act_form_t f[] = {
      {.shape = work, .key = 1, .input_event = true},
      {.shape = end, .key = 1, .checkpoint = SG_ACT_CHECK_ACK}};
  sg_act_input_t input = {.success_only = true};
  sg_act_rule_t rule = {.forms = f, .count = 2, .input = &input};
  input.retire_prefix = true;
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "handle 1; handle 2; ack 1; exit 7123";
  n = 33;
  e.bank_size = strlen(s);
  for (unsigned j = 0; j < initial.count; ++j)
    rows[j].start = n + j;

  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_INPUT_PENDING);
  CHECK(got.gap_field == 2 && got.report.explicit_exit);
  f[1].alternative = true;
  f[1].other = 7;
  CHECK(sg_act_paths(s, n, &e, &rule).witness.finding == SG_ACT_INPUT_PENDING);
  st_policy_free(work);
  st_policy_free(end);
}

static void revision_reopens_exact_record_without_erasing_neighbors(void) {
  const char *s = "handle 1; handle 2; revise 1; handle 1; ack 2123";
  unsigned n = 45;
  shell_source_span_t rows[] = {FIELD(n + 0, 1), FIELD(n + 1, 1),
                                FIELD(n + 2, 1)};
  shell_act_args_t initial = {rows, 3};
  shell_act_entry_t e = clean;
  e.indexed_arrays = e.extended_loops = true;
  e.positionals = &initial;
  e.bank_size = strlen(s);
  st_policy_t *work = shape("handle *"), *end = shape("ack *");
  sg_act_form_t f[] = {
      {.shape = work, .key = 1, .input_event = true},
      {.shape = end, .key = 1, .checkpoint = SG_ACT_CHECK_ACK}};
  sg_act_input_t input = {.success_only = true};
  sg_act_rule_t rule = {.forms = f, .count = 2, .input = &input};
  st_policy_t *rev = shape("revise *");
  sg_act_form_t all[] = {
      f[0],
      f[1],
      {.shape = rev, .key = 1, .raw = 7, .checkpoint = SG_ACT_CHECK_REVISE}};
  rule.forms = all;
  rule.count = 3;
  input.unique = true;
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "handle 1; handle 2; revise 1; ack 2123";
  n = 35;
  e.bank_size = strlen(s);
  for (unsigned j = 0; j < initial.count; ++j)
    rows[j].start = n + j;

  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_INPUT_GAP);
  CHECK(got.input_mask == 2 && got.gap_field == 1);
  s = "handle 1; ack 1; revise 1123";
  n = (unsigned)strlen(s) - 3;
  e.bank_size = strlen(s);
  for (unsigned j = 0; j < 3; ++j)
    rows[j].start = n + j;
  CHECK(sg_act_evaluate(s, n, &e, &rule).finding == SG_ACT_INPUT_RETIRED);
  st_policy_free(rev);
  st_policy_free(work);
  st_policy_free(end);
}

static void attempt_limits_are_local_to_manifest_occurrences(void) {
  const char *s = "handle 1; handle 2; handle 1123";
  unsigned n = 28;
  shell_source_span_t rows[] = {FIELD(n + 0, 1), FIELD(n + 1, 1),
                                FIELD(n + 2, 1)};
  shell_act_args_t initial = {rows, 3};
  shell_act_entry_t e = clean;
  e.indexed_arrays = e.extended_loops = true;
  e.positionals = &initial;
  e.bank_size = strlen(s);
  st_policy_t *work = shape("handle *"), *end = shape("ack *");
  sg_act_form_t f[] = {
      {.shape = work, .key = 1, .input_event = true},
      {.shape = end, .key = 1, .checkpoint = SG_ACT_CHECK_ACK}};
  sg_act_input_t input = {.success_only = true};
  sg_act_rule_t rule = {.forms = f, .count = 2, .input = &input};
  input.bound_attempts = true;
  input.max_attempts = 2;
  f[0].raw = 7;
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "handle 1; handle 2; handle 1; handle 1123";
  n = 38;
  e.bank_size = strlen(s);
  for (unsigned j = 0; j < initial.count; ++j)
    rows[j].start = n + j;

  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_INPUT_ATTEMPTS);
  CHECK(got.ordinal == 3 && got.gap_field == 1 && !got.input_mask);
  f[0].alternative = true;
  f[0].other = 0;
  CHECK(sg_act_paths(s, n, &e, &rule).witness.finding == SG_ACT_INPUT_ATTEMPTS);
  st_policy_free(work);
  st_policy_free(end);
}

static void later_acknowledgement_cannot_repair_a_missed_pass_deadline(void) {
  const char *s = "for k in 1 2; do handle \"$k\"; ack \"$k\"; done123";
  unsigned n = 44;
  shell_source_span_t rows[] = {FIELD(n + 0, 1), FIELD(n + 1, 1),
                                FIELD(n + 2, 1)};
  shell_act_args_t initial = {rows, 3};
  shell_act_entry_t e = clean;
  e.indexed_arrays = e.extended_loops = true;
  e.positionals = &initial;
  e.bank_size = strlen(s);
  st_policy_t *work = shape("handle *"), *end = shape("ack *");
  sg_act_form_t f[] = {
      {.shape = work, .key = 1, .input_event = true},
      {.shape = end, .key = 1, .checkpoint = SG_ACT_CHECK_ACK}};
  sg_act_input_t input = {.success_only = true};
  sg_act_rule_t rule = {.forms = f, .count = 2, .input = &input};
  sg_act_pass_t pass = {.site = FIELD(0, n), .settle_prefix = true};
  rule.pass = &pass;
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "for k in 1 2; do handle \"$k\"; done; ack 2123";
  n = 41;
  e.bank_size = strlen(s);
  for (unsigned j = 0; j < initial.count; ++j)
    rows[j].start = n + j;
  pass.site.length = (unsigned)(strstr(s, "; ack") - s);
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_INPUT_PENDING);
  CHECK(got.pass_id == 1 && got.gap_field == 1 && got.retired_mask == 3);
  pass.settle_prefix = false;
  CHECK(sg_act_paths(s, n, &e, &rule).status == SG_EFFECT_NO_MATCH);
  st_policy_free(work);
  st_policy_free(end);
}

static void failed_acknowledgement_does_not_authorize_publication(void) {
  const char *s = "handle 1; ack 1 && publish 1123";
  unsigned n = 28;
  shell_source_span_t rows[] = {FIELD(n + 0, 1), FIELD(n + 1, 1),
                                FIELD(n + 2, 1)};
  shell_act_args_t initial = {rows, 3};
  shell_act_entry_t e = clean;
  e.indexed_arrays = e.extended_loops = true;
  e.positionals = &initial;
  e.bank_size = strlen(s);
  st_policy_t *work = shape("handle *"), *end = shape("ack *");
  sg_act_form_t f[] = {
      {.shape = work, .key = 1, .input_event = true},
      {.shape = end, .key = 1, .checkpoint = SG_ACT_CHECK_ACK}};
  sg_act_input_t input = {.success_only = true};
  sg_act_rule_t rule = {.forms = f, .count = 2, .input = &input};
  st_policy_t *dep = shape("publish *");
  sg_act_form_t all[] = {
      f[0], f[1], {.shape = dep, .key = 1, .checkpoint = SG_ACT_CHECK_USE}};
  rule.forms = all;
  rule.count = 3;
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "handle 1; ack 1; publish 1123";
  n = 26;
  e.bank_size = strlen(s);
  for (unsigned j = 0; j < initial.count; ++j)
    rows[j].start = n + j;
  all[1].raw = 7;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_INPUT_UNCONFIRMED);
  CHECK(got.input_mask == 1 && !got.retired_mask);
  all[1].alternative = true;
  all[1].other = 0;
  CHECK(sg_act_paths(s, n, &e, &rule).witness.finding ==
        SG_ACT_INPUT_UNCONFIRMED);
  st_policy_free(dep);
  st_policy_free(work);
  st_policy_free(end);
}

static void prefix_coverage_is_not_merged_into_impossible_witnesses(void) {
  const char *s = "handle 1; ack 1; handle 2 && ack 2123";
  unsigned n = 34;
  shell_source_span_t rows[] = {FIELD(n + 0, 1), FIELD(n + 1, 1),
                                FIELD(n + 2, 1)};
  shell_act_args_t initial = {rows, 3};
  shell_act_entry_t e = clean;
  e.indexed_arrays = e.extended_loops = true;
  e.positionals = &initial;
  e.bank_size = strlen(s);
  st_policy_t *work = shape("handle *"), *end = shape("ack *");
  sg_act_form_t f[] = {
      {.shape = work, .key = 1, .input_event = true},
      {.shape = end, .key = 1, .checkpoint = SG_ACT_CHECK_ACK}};
  sg_act_input_t input = {.success_only = true};
  sg_act_rule_t rule = {.forms = f, .count = 2, .input = &input};
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "handle 1; ack 1; ack 2123";
  n = 22;
  e.bank_size = strlen(s);
  for (unsigned j = 0; j < initial.count; ++j)
    rows[j].start = n + j;

  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_INPUT_GAP);
  sg_act_paths_t paths = sg_act_paths(s, n, &e, &rule);
  CHECK(!paths.complete && !paths.may_process && !paths.must_retire);
  s = "handle 1; ack 1; handle 2 && ack 2123";
  n = (unsigned)strlen(s) - 3;
  e.bank_size = strlen(s);
  for (unsigned j = 0; j < 3; ++j)
    rows[j].start = n + j;
  f[1].alternative = true;
  f[1].other = 9;
  paths = sg_act_paths(s, n, &e, &rule);
  CHECK(paths.complete && paths.routes == 4 && paths.must_process == 3 &&
        paths.may_process == 3 && paths.may_retire == 3 && !paths.must_retire);
  st_policy_free(work);
  st_policy_free(end);
}

static void service_preconditions_follow_actual_function_calls(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("put");
  st_policy_t *p1 = shape("drop");
  st_policy_t *p2 = shape("check");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};

  const char *s = "f(){ put; }; f; check";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "put; drop; check";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_SERVICE_PRE);
  CHECK(got.ordinal == 2 && !got.state);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void service_exit_debts_follow_raw_results(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("put");
  st_policy_t *p1 = shape("drop");
  st_policy_t *p2 = shape("check");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  q.forbidden = 1;
  const char *s = "put && drop";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "put && drop";
  f[1].raw = 7;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_SERVICE_EXIT);
  CHECK(got.state == 1 && got.report.status == 7);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void restore_compares_only_selected_observables(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("put");
  st_policy_t *p1 = shape("drop");
  st_policy_t *p2 = shape("check");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  q.initial = 1;
  q.restore = 1;
  x[0].set = 3;
  const char *s = "drop; put; false";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "drop; false";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_SERVICE_RESTORE);
  CHECK(got.report.status == 1);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void rolling_upgrades_cannot_ignore_stragglers(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("add");
  st_policy_t *p1 = shape("remove");
  st_policy_t *p2 = shape("upgrade");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  q.initial = 1;
  x[0].set = 2;
  x[2] = (sg_act_change_t){.set = 4};
  sg_act_relation_t link = {.trigger = 4, .conflicts = 1, .requires_all = 2};
  q.relations = &link;
  q.relation_count = 1;
  const char *s = "add; remove; upgrade";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "add; upgrade; remove";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_SERVICE_CONFLICT);
  CHECK(got.ordinal == 1);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void weight_rebalance_is_never_split_at_a_single_commit(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("switch");
  st_policy_t *p1 = shape("partial");
  st_policy_t *p2 = shape("finish");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  uint32_t weights[64] = {100, 80, 20};
  q.weights = weights;
  q.total = 100;
  q.initial = 1;
  x[0] = (sg_act_change_t){.set = 6, .clear = 1};
  x[1].set = 2;
  x[2] = (sg_act_change_t){.set = 4};
  const char *s = "switch";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "partial; finish";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_SERVICE_TOTAL);
  CHECK(got.ordinal == 0 && got.state == 6);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void quorum_counts_only_eligible_members(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("put");
  st_policy_t *p1 = shape("drop");
  st_policy_t *p2 = shape("check");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  q.initial = 5;
  q.eligible = 3;
  q.quorum = 1;
  x[0].set = 2;
  const char *s = "put; drop";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "drop; put";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_SERVICE_QUORUM);
  CHECK(got.ordinal == 0);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void service_commit_can_use_nonzero_protocol_bytes(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("put");
  st_policy_t *p1 = shape("drop");
  st_policy_t *p2 = shape("check");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  sg_act_outcomes_t accepted = {{0, 0, 0, UINT64_C(1) << 63}};
  x[0].commits = &accepted;
  f[0].raw = 255;
  const char *s = "put || check";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "put; check";
  f[0].raw = 0;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_SERVICE_PRE);
  CHECK(!got.state);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void failed_changes_can_leave_staged_facts(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("put");
  st_policy_t *p1 = shape("drop");
  st_policy_t *p2 = shape("check");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  q.forbidden = 2;
  f[0].raw = 4;
  x[0].failure_set = 2;
  x[1].clear = 2;
  const char *s = "put || drop";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "put && drop";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_SERVICE_EXIT);
  CHECK(got.state == 2);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void durable_reference_cannot_precede_its_payload(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("store");
  st_policy_t *p1 = shape("flush");
  st_policy_t *p2 = shape("publish");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  sg_act_relation_t link = {.trigger = 2, .requires_all = 1};
  q.recovery = &link;
  q.recovery_count = 1;
  x[1] = (sg_act_change_t){.flush = 1};
  x[2] = (sg_act_change_t){.set = 2, .flush = 2};
  const char *s = "store; flush; publish";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "store; publish; flush";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_SERVICE_CRASH);
  CHECK(got.ordinal == 1 && got.durable == 3);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void durability_is_not_volatile_presence(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("put");
  st_policy_t *p1 = shape("drop");
  st_policy_t *p2 = shape("check");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  q.synced = 1;
  x[2].flush = 1;
  const char *s = "put; check";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "put; check";
  f[2].raw = 5;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_SERVICE_DIRTY);
  CHECK(!got.durable && got.state);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void service_entry_choice_survives_nested_calls(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("put");
  st_policy_t *p1 = shape("drop");
  st_policy_t *p2 = shape("check");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  uint64_t worlds[] = {0, 1};
  q.worlds = worlds;
  q.world_count = 2;
  q.restore = 1;
  const char *s = "f(){ true; }; f";
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "f(){ drop; }; f";
  sg_act_paths_t path = sg_act_paths(s, strlen(s), &e, &rule);
  sg_act_result_t got = path.witness;
  CHECK(got.finding == SG_ACT_SERVICE_RESTORE);
  CHECK(path.routes == 2 && got.entry_state == 1 && !got.state);
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_UNKNOWN);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void service_probes_constrain_branch_replay(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("put");
  st_policy_t *p1 = shape("drop");
  st_policy_t *p2 = shape("check");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  uint64_t worlds[] = {0, 1};
  q.worlds = worlds;
  q.world_count = 2;
  q.restore = 1;
  x[2] = (sg_act_change_t){.probe = 1};
  f[2].alternative = true;
  f[2].other = 3;
  const char *s = "if check; then drop; put; else put; drop; fi";
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "if check; then drop; else put; drop; fi";
  sg_act_paths_t path = sg_act_paths(s, strlen(s), &e, &rule);
  sg_act_result_t got = path.witness;
  CHECK(got.finding == SG_ACT_SERVICE_RESTORE);
  CHECK(path.routes == 2 && got.entry_state == 1);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void restore_operation_keeps_independent_changes(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("put");
  st_policy_t *p1 = shape("drop");
  st_policy_t *p2 = shape("check");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  uint64_t worlds[] = {0, 1};
  q.worlds = worlds;
  q.world_count = 2;
  q.restore = 1;
  q.required = 2;
  x[0].set = 3;
  x[1].reset = 1;
  const char *s = "put; drop";
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "put; drop";
  x[1].reset = 0;
  sg_act_paths_t path = sg_act_paths(s, strlen(s), &e, &rule);
  sg_act_result_t got = path.witness;
  CHECK(got.finding == SG_ACT_SERVICE_RESTORE);
  CHECK(got.entry_state == 1 && got.state == 2);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void service_projections_refuse_partial_sets(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("put");
  st_policy_t *p1 = shape("drop");
  st_policy_t *p2 = shape("check");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  f[0].alternative = true;
  f[0].other = 9;
  q.initial = 2;
  x[0].flush = 3;
  const char *s = "put";
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "put";
  sg_act_paths_t ok = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(ok.complete && ok.may_live == 3 && ok.must_live == 2 &&
        ok.may_durable == 3 && !ok.must_durable);
  q.required = 1;
  sg_act_paths_t path = sg_act_paths(s, strlen(s), &e, &rule);
  sg_act_result_t got = path.witness;
  CHECK(got.finding == SG_ACT_SERVICE_EXIT);
  CHECK(!path.complete && !path.may_live && !path.must_durable);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void service_updates_bind_dynamic_loop_values(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("put *");
  st_policy_t *p1 = shape("drop");
  st_policy_t *p2 = shape("check");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  sg_act_item_t items[] = {{.name = {"A", 1}, .set = 1},
                           {.name = {"B", 1}, .set = 2}};
  x[0] = (sg_act_change_t){.items = items, .item_count = 2, .field = 1};
  q.required = 3;
  e.extended_loops = true;
  const char *s = "for v in A B; do put \"$v\"; done";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "put A; put C";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_UNKNOWN);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void service_vectors_have_no_intermediate_commit(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("put * *");
  st_policy_t *p1 = shape("drop");
  st_policy_t *p2 = shape("check");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  sg_act_item_t items[] = {{.name = {"A", 1}, .set = 1},
                           {.name = {"B", 1}, .set = 2}};
  x[0] = (sg_act_change_t){.items = items, .item_count = 2, .field = 1};
  q.required = 3;
  x[0].suffix = true;
  uint32_t weights[64] = {80, 20};
  q.weights = weights;
  q.total = 100;
  const char *s = "put A B";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "put B A";
  items[1].clear = 1;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_UNKNOWN);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void sibling_writes_cannot_supply_vector_preconditions(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("put * *");
  st_policy_t *p1 = shape("drop");
  st_policy_t *p2 = shape("check");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  sg_act_item_t items[] = {{.name = {"A", 1}, .set = 1},
                           {.name = {"B", 1}, .set = 2}};
  x[0] = (sg_act_change_t){.items = items, .item_count = 2, .field = 1};
  q.required = 3;
  x[0].suffix = true;
  items[1].need = 1;
  q.initial = 1;
  const char *s = "put A B";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "put A B";
  q.initial = 0;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_SERVICE_PRE);
  CHECK(!got.ordinal);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void declarative_flush_distinguishes_payload_from_reference(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("flush *");
  st_policy_t *p1 = shape("drop");
  st_policy_t *p2 = shape("check");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  sg_act_item_t items[] = {{.name = {"A", 1}, .set = 1},
                           {.name = {"B", 1}, .set = 2}};
  x[0] = (sg_act_change_t){.items = items, .item_count = 2, .field = 1};
  q.required = 3;
  q.initial = 3;
  items[0].flush = 1;
  items[1].flush = 2;
  sg_act_relation_t link = {.trigger = 2, .requires_all = 1};
  q.recovery = &link;
  q.recovery_count = 1;
  const char *s = "flush A; flush B";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "flush B; flush A";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_SERVICE_CRASH);
  CHECK(!got.ordinal);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void service_aliases_cannot_double_assign_one_resource(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("put * *");
  st_policy_t *p1 = shape("drop");
  st_policy_t *p2 = shape("check");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  sg_act_item_t items[] = {{.name = {"A", 1}, .set = 1},
                           {.name = {"B", 1}, .set = 2}};
  x[0] = (sg_act_change_t){.items = items, .item_count = 2, .field = 1};
  q.required = 3;
  x[0].suffix = true;
  items[0].exclusive = 1;
  items[1].exclusive = 2;
  const char *s = "put A B";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "put B A";
  items[1].exclusive = 1;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_SERVICE_DUPLICATE);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void shared_backup_dependencies_are_not_one_hop(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("put");
  st_policy_t *p1 = shape("drop");
  st_policy_t *p2 = shape("check");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  uint64_t deps[64] = {0, 1, 2, 2};
  q.dependencies = deps;
  q.roots = 12;
  q.initial = 31;
  x[0] = (sg_act_change_t){.clear = 16};
  x[2] = (sg_act_change_t){.set = 1};
  const char *s = "put";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "drop; check";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_SERVICE_MISSING);
  CHECK(got.missing == 1 && got.state == 31 && got.ordinal == 0);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void retiring_one_shared_root_preserves_other_dependencies(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("put");
  st_policy_t *p1 = shape("drop");
  st_policy_t *p2 = shape("check");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  uint64_t deps[64] = {0, 1, 2, 2};
  q.dependencies = deps;
  q.roots = 12;
  q.initial = 31;
  x[0] = (sg_act_change_t){.release = 4};
  x[2] = (sg_act_change_t){.release = 8};
  const char *s = "put; check; drop";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "put; drop";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_SERVICE_MISSING);
  CHECK(got.retained == 8 && got.missing == 1);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void retention_vectors_resolve_names_under_function_forwarding(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("retain * *");
  st_policy_t *p1 = shape("drop");
  st_policy_t *p2 = shape("check");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  uint64_t deps[64] = {0, 1, 2, 2};
  q.dependencies = deps;
  q.roots = 12;
  q.initial = 31;
  q.roots = 0;
  sg_act_item_t targets[] = {{.name = {"C", 1}, .retain = 4},
                             {.name = {"D", 1}, .retain = 8}};
  x[0] = (sg_act_change_t){
      .items = targets, .field = 1, .item_count = 2, .suffix = true};
  const char *s = "f(){ retain \"$1\" \"$2\"; }; f C D; check";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "retain C D; drop";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_SERVICE_MISSING);
  CHECK(got.retained == 12);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void volatile_repair_does_not_restore_durable_backups(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("put");
  st_policy_t *p1 = shape("drop");
  st_policy_t *p2 = shape("check");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  uint64_t deps[64] = {0, 1, 2, 2};
  q.dependencies = deps;
  q.roots = 12;
  q.initial = 31;
  q.durable_backing = true;
  q.durable = 30;
  q.roots = 0;
  x[0].flush = 1;
  x[2].retain = 4;
  const char *s = "put; check";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "check; put";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_SERVICE_BACKING);
  CHECK(got.missing == 1 && got.durable == 31);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void service_entry_cuts_include_zero_request_routes(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("put");
  st_policy_t *p1 = shape("drop");
  st_policy_t *p2 = shape("check");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  uint64_t deps[64] = {0, 1, 2, 2};
  q.dependencies = deps;
  q.roots = 12;
  q.initial = 31;
  q.check_entry = true;
  const char *s = "true";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "put";
  q.initial = 30;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_SERVICE_MISSING);
  CHECK(got.missing == 1 && !got.site.length);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void service_terminal_contract_uses_exposed_script_status(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("put");
  st_policy_t *p1 = shape("drop");
  st_policy_t *p2 = shape("check");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  q.publish = q.rollback = 1;
  const char *s = "put";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "put; false";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_SERVICE_ROLLBACK);
  CHECK(got.report.status == 1);
  s = "true";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).finding ==
        SG_ACT_SERVICE_PUBLISH);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void service_preconditions_check_unflushed_reads(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("put");
  st_policy_t *p1 = shape("flush");
  st_policy_t *p2 = shape("check");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  x[1] = (sg_act_change_t){.flush = 1};
  x[2].persisted = 1;
  const char *s = "put; flush; check";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "put; check; flush";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_SERVICE_UNFLUSHED);
  CHECK(got.ordinal == 1);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void maintenance_cost_follows_actual_activation(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("alpha");
  st_policy_t *p1 = shape("beta");
  st_policy_t *p2 = shape("gamma");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  sg_act_cost_t costs[] = {{.duration = 4}, {.duration = 5}, {.duration = 2}};
  sg_act_window_t window = {.limit = 6};
  rule.service = NULL;
  rule.window = &window;
  for (unsigned i = 0; i < 3; i++) {
    f[i].change = NULL;
    f[i].cost = costs + i;
  }
  const char *s = "f(){ alpha; gamma; }; f";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "f(){ alpha; beta; }; f";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_WINDOW);
  CHECK(got.elapsed == 9 && got.ordinal == 1);
  f[1].cost = NULL;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_UNKNOWN);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void selective_wait_does_not_serialize_other_workers(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("alpha");
  st_policy_t *p1 = shape("beta");
  st_policy_t *p2 = shape("gamma");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  sg_act_cost_t costs[] = {{.duration = 4}, {.duration = 5}, {.duration = 2}};
  sg_act_window_t window = {.limit = 6};
  rule.service = NULL;
  rule.window = &window;
  for (unsigned i = 0; i < 3; i++) {
    f[i].change = NULL;
    f[i].cost = costs + i;
  }
  e = job_entry;
  const char *s = "alpha & p=$!; beta & wait \"$p\"; gamma; wait";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "alpha & beta & wait; gamma";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_WINDOW);
  CHECK(got.elapsed == 7);
  s = "alpha & beta & wait";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).elapsed == 5);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void pipeline_window_uses_parallel_stage_completion(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("alpha");
  st_policy_t *p1 = shape("beta");
  st_policy_t *p2 = shape("gamma");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  sg_act_cost_t costs[] = {{.duration = 4}, {.duration = 5}, {.duration = 2}};
  sg_act_window_t window = {.limit = 6};
  rule.service = NULL;
  rule.window = &window;
  for (unsigned i = 0; i < 3; i++) {
    f[i].change = NULL;
    f[i].cost = costs + i;
  }
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6};
  e.io = &io;
  e.foreground_pipes = true;
  sg_act_pipeline_rule_t pipeline = {0};
  rule.pipeline = &pipeline;
  window.simultaneous = true;
  const char *s = "alpha | beta";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "alpha | beta; gamma";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_WINDOW);
  CHECK(got.elapsed == 7 && got.ordinal == 2);
  window.simultaneous = false;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_UNKNOWN);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void nonzero_cost_can_exhaust_a_recovery_window(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("alpha");
  st_policy_t *p1 = shape("beta");
  st_policy_t *p2 = shape("gamma");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  sg_act_cost_t costs[] = {{.duration = 4}, {.duration = 5}, {.duration = 2}};
  sg_act_window_t window = {.limit = 6};
  rule.service = NULL;
  rule.window = &window;
  for (unsigned i = 0; i < 3; i++) {
    f[i].change = NULL;
    f[i].cost = costs + i;
  }
  costs[0].separate_failure = true;
  costs[0].failure_duration = 5;
  const char *s = "! alpha && gamma";
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "! alpha && gamma";
  f[0].alternative = true;
  f[0].other = 3;
  sg_act_paths_t path = sg_act_paths(s, strlen(s), &e, &rule);
  sg_act_result_t got = path.witness;
  CHECK(got.finding == SG_ACT_WINDOW);
  CHECK(got.elapsed == 7);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void maintenance_ranges_do_not_publish_short_prefixes(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("alpha");
  st_policy_t *p1 = shape("beta");
  st_policy_t *p2 = shape("gamma");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  sg_act_cost_t costs[] = {{.duration = 4}, {.duration = 5}, {.duration = 2}};
  sg_act_window_t window = {.limit = 6};
  rule.service = NULL;
  rule.window = &window;
  for (unsigned i = 0; i < 3; i++) {
    f[i].change = NULL;
    f[i].cost = costs + i;
  }
  f[0].alternative = true;
  f[0].other = 2;
  const char *s = "alpha && gamma";
  CHECK(sg_act_paths(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "alpha && beta";
  const char *ok = "alpha && gamma";
  sg_act_paths_t range = sg_act_paths(ok, strlen(ok), &e, &rule);
  CHECK(range.min_elapsed == 4 && range.max_elapsed == 6 && range.routes == 2);
  sg_act_paths_t path = sg_act_paths(s, strlen(s), &e, &rule);
  sg_act_result_t got = path.witness;
  CHECK(got.finding == SG_ACT_WINDOW);
  CHECK(!path.complete && !path.max_elapsed);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void stage_deadline_is_not_a_global_completion_test(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("alpha");
  st_policy_t *p1 = shape("beta");
  st_policy_t *p2 = shape("gamma");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  sg_act_cost_t costs[] = {{.duration = 4}, {.duration = 5}, {.duration = 2}};
  sg_act_window_t window = {.limit = 6};
  rule.service = NULL;
  rule.window = &window;
  for (unsigned i = 0; i < 3; i++) {
    f[i].change = NULL;
    f[i].cost = costs + i;
  }
  e = job_entry;
  window.limit = 9;
  costs[2].deadline = true;
  costs[2].due = 2;
  const char *s = "beta & gamma; wait";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "beta & wait; gamma";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_DEADLINE);
  CHECK(got.elapsed == 7 && got.ordinal == 1);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void worker_time_budget_accumulates_across_lanes(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("alpha");
  st_policy_t *p1 = shape("beta");
  st_policy_t *p2 = shape("gamma");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  sg_act_cost_t costs[] = {{.duration = 4}, {.duration = 5}, {.duration = 2}};
  sg_act_window_t window = {.limit = 6};
  rule.service = NULL;
  rule.window = &window;
  for (unsigned i = 0; i < 3; i++) {
    f[i].change = NULL;
    f[i].cost = costs + i;
  }
  e = job_entry;
  window.bound_work = true;
  window.work_limit = 7;
  const char *s = "alpha & gamma & wait";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "alpha & beta & wait";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_WORK);
  CHECK(got.elapsed == 5 && got.work == 9);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void delayed_availability_does_not_consume_compute_time(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("alpha");
  st_policy_t *p1 = shape("beta");
  st_policy_t *p2 = shape("gamma");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  sg_act_cost_t costs[] = {{.duration = 4}, {.duration = 5}, {.duration = 2}};
  sg_act_window_t window = {.limit = 6};
  rule.service = NULL;
  rule.window = &window;
  for (unsigned i = 0; i < 3; i++) {
    f[i].change = NULL;
    f[i].cost = costs + i;
  }
  e = job_entry;
  costs[2].release = 3;
  const char *s = "alpha & gamma & wait";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "gamma; alpha";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_WINDOW);
  CHECK(got.elapsed == 9 && got.work == 6);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void submission_cost_applies_without_external_requests(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("alpha");
  st_policy_t *p1 = shape("beta");
  st_policy_t *p2 = shape("gamma");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  sg_act_cost_t costs[] = {{.duration = 4}, {.duration = 5}, {.duration = 2}};
  sg_act_window_t window = {.limit = 6};
  rule.service = NULL;
  rule.window = &window;
  for (unsigned i = 0; i < 3; i++) {
    f[i].change = NULL;
    f[i].cost = costs + i;
  }
  e = job_entry;
  window.submission = 4;
  const char *s = "f(){ true; }; f & wait";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "f(){ true; }; f & f & wait";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_WINDOW);
  CHECK(got.elapsed == 8 && !got.work && !got.report.requests);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void join_cost_uses_the_retired_set(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("alpha");
  st_policy_t *p1 = shape("beta");
  st_policy_t *p2 = shape("gamma");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  sg_act_cost_t costs[] = {{.duration = 4}, {.duration = 5}, {.duration = 2}};
  sg_act_window_t window = {.limit = 6};
  rule.service = NULL;
  rule.window = &window;
  for (unsigned i = 0; i < 3; i++) {
    f[i].change = NULL;
    f[i].cost = costs + i;
  }
  e = job_entry;
  window.barrier = 1;
  const char *s = "alpha & beta & wait; wait";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "alpha & beta & wait \"$!\"; wait";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_WINDOW);
  CHECK(got.elapsed == 7 && got.ordinal == 2);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void reservations_use_each_worker_high_water_mark(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("alpha");
  st_policy_t *p1 = shape("beta");
  st_policy_t *p2 = shape("gamma");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  sg_act_cost_t costs[] = {{.duration = 4}, {.duration = 5}, {.duration = 2}};
  sg_act_window_t window = {.limit = 6};
  rule.service = NULL;
  rule.window = &window;
  for (unsigned i = 0; i < 3; i++) {
    f[i].change = NULL;
    f[i].cost = costs + i;
  }
  e = job_entry;
  window.limit = 12;
  window.bound_units = true;
  window.capacity = 5;
  costs[0].units = 3;
  costs[1].units = 4;
  costs[2].units = 2;
  const char *s = "f(){ alpha; beta; }; f & wait; gamma";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "f(){ alpha; beta; }; f & gamma; wait";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_CAPACITY);
  CHECK(got.peak_units == 6);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void pipeline_reservations_reset_between_groups(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("alpha");
  st_policy_t *p1 = shape("beta");
  st_policy_t *p2 = shape("gamma");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  sg_act_cost_t costs[] = {{.duration = 4}, {.duration = 5}, {.duration = 2}};
  sg_act_window_t window = {.limit = 6};
  rule.service = NULL;
  rule.window = &window;
  for (unsigned i = 0; i < 3; i++) {
    f[i].change = NULL;
    f[i].cost = costs + i;
  }
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6};
  e.io = &io;
  e.foreground_pipes = true;
  sg_act_pipeline_rule_t pipeline = {0};
  rule.pipeline = &pipeline;
  window.simultaneous = true;
  window.limit = 12;
  window.bound_units = true;
  window.capacity = 5;
  costs[0].units = 3;
  costs[1].units = 4;
  costs[2].units = 1;
  const char *s = "alpha | gamma; beta | gamma";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "alpha | beta";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_CAPACITY);
  CHECK(got.peak_units == 7 && got.elapsed == 5);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void ordered_copy_preserves_unread_input_not_just_ranges(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("put");
  st_policy_t *p1 = shape("drop");
  st_policy_t *p2 = shape("check");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  sg_act_copy_t move = {
      .from = 0, .to = 1, .length = 4, .backward = true, .original = true};
  x[0] = (sg_act_change_t){.copy = &move};
  const char *s = "put";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "put";
  move.backward = false;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_SERVICE_CLOBBER);
  CHECK(got.block == 2 && !got.ordinal);
  move.length = 65;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_UNKNOWN);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void volume_postcondition_tracks_scratch_copies(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("put");
  st_policy_t *p1 = shape("drop");
  st_policy_t *p2 = shape("check");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  sg_act_copy_t move = {
      .from = 0, .to = 1, .length = 4, .backward = true, .original = true};
  x[0] = (sg_act_change_t){.copy = &move};
  move.to = 12;
  sg_act_copy_t next = {.from = 12, .to = 1, .length = 4};
  x[1].copy = &next;
  sg_act_slice_t need = {0, 1, 4};
  q.final_slice = &need;
  move.original = false;
  const char *s = "put; drop";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "drop; put";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_SERVICE_SLICE);
  CHECK(got.block == 2);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void failed_backward_move_changes_only_the_completed_suffix(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("put");
  st_policy_t *p1 = shape("drop");
  st_policy_t *p2 = shape("check");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  sg_act_copy_t move = {
      .from = 0, .to = 1, .length = 4, .backward = true, .original = true};
  x[0] = (sg_act_change_t){.copy = &move};
  move.failed_count = 2;
  f[0].raw = 7;
  sg_act_slice_t need = {2, 3, 2};
  q.final_slice = &need;
  const char *s = "put || true";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "put || true";
  move.failed_count = 1;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_SERVICE_SLICE);
  CHECK(got.block == 4);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void snapshot_move_reads_the_current_not_entry_volume(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("put");
  st_policy_t *p1 = shape("drop");
  st_policy_t *p2 = shape("check");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  sg_act_copy_t move = {
      .from = 0, .to = 1, .length = 4, .backward = true, .original = true};
  x[0] = (sg_act_change_t){.copy = &move};
  move.backward = false;
  move.snapshot = true;
  const char *s = "put";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "put; put";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_SERVICE_CLOBBER);
  CHECK(got.ordinal == 1 && got.block == 2);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void ordered_move_choice_depends_on_actual_direction_field(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("shift_blocks *");
  st_policy_t *p1 = shape("drop");
  st_policy_t *p2 = shape("check");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  sg_act_copy_t move = {
      .from = 0, .to = 1, .length = 4, .backward = true, .original = true};
  x[0] = (sg_act_change_t){.copy = &move};
  sg_act_copy_t forward = move;
  forward.backward = false;
  sg_act_item_t items[] = {{.name = {"forward", 7}, .copy = &forward},
                           {.name = {"reverse", 7}, .copy = &move}};
  x[0] = (sg_act_change_t){.items = items, .item_count = 2, .field = 1};
  const char *s = "f(){ shift_blocks \"$1\"; }; f reverse";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "f(){ shift_blocks \"$1\"; }; f forward";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_SERVICE_CLOBBER);
  CHECK(got.block == 2);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void later_repairs_cannot_justify_an_early_consumer(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("put");
  st_policy_t *p1 = shape("drop");
  st_policy_t *p2 = shape("check");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  sg_act_copy_t move = {
      .from = 0, .to = 1, .length = 4, .backward = true, .original = true};
  x[0] = (sg_act_change_t){.copy = &move};
  sg_act_slice_t part = {0, 1, 4};
  x[2] = (sg_act_change_t){.read_slice = &part};
  f[2].raw = 7;
  const char *s = "put; check";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "check; put";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_SERVICE_SLICE);
  CHECK(!got.ordinal && got.block == 2 && !got.report.status);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void rewriting_a_scratch_block_breaks_downstream_origin(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("put");
  st_policy_t *p1 = shape("drop");
  st_policy_t *p2 = shape("check");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  sg_act_copy_t move = {
      .from = 0, .to = 1, .length = 4, .backward = true, .original = true};
  x[0] = (sg_act_change_t){.copy = &move};
  move.to = 12;
  sg_act_copy_t next = {.from = 12, .to = 1, .length = 4};
  x[1].copy = &next;
  x[2] = (sg_act_change_t){.overwrite = UINT64_C(1) << 14};
  sg_act_slice_t part = {0, 1, 4};
  q.final_slice = &part;
  const char *s = "put; drop; check";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "put; check; drop";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_SERVICE_SLICE);
  CHECK(got.block == 4);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void crash_cut_needs_the_actual_durable_volume(void) {
  shell_act_entry_t e = clean;
  st_policy_t *p0 = shape("put");
  st_policy_t *p1 = shape("drop");
  st_policy_t *p2 = shape("check");
  sg_act_change_t x[3] = {{.set = 1}, {.clear = 1}, {.need = 1}};
  sg_act_form_t f[] = {{.shape = p0, .change = &x[0]},
                       {.shape = p1, .change = &x[1]},
                       {.shape = p2, .change = &x[2]}};
  sg_act_service_t q = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .service = &q};
  sg_act_copy_t move = {
      .from = 0, .to = 1, .length = 4, .backward = true, .original = true};
  x[0] = (sg_act_change_t){.copy = &move};
  sg_act_slice_t part = {0, 1, 4};
  q.recover_slice = &part;
  q.published = 2;
  x[0].flush_blocks = 14;
  x[1] = (sg_act_change_t){.flush_blocks = 16};
  x[2] = (sg_act_change_t){.set = 2, .flush = 2};
  const char *s = "put; drop; check";
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "put; check; drop";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_SERVICE_DISK);
  CHECK(got.block == 5 && got.ordinal == 1);
  st_policy_free(p0);
  st_policy_free(p1);
  st_policy_free(p2);
}

static void uninitialized_local_shadows_without_assignment(void) {
  const char *s = "f(){ local x; emit \"${x-missing}\"; x=new; local x; emit "
                  "\"$x\"; }; x=old; f; emit \"$x\"";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.scalar_output = true;
  e.extended_loops = true;
  e.parameter_choices = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 3 && !memcmp(s + seen.arg[0], "missing", 7) &&
        !memcmp(s + seen.arg[1], "new", 3) &&
        !memcmp(s + seen.arg[2], "old", 3));
  e.scalar_output = false;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
  s = "f(){ local MODE; run; MODE=red; run; }; MODE=blue; export MODE; f; run";
  shell_act_initial_t var = {.name = FIELD(11, 4), .absent = true};
  e.scalar_output = true;
  e.initial = &var;
  e.initial_count = 1;
  e.bank_size = strlen(s);
  env_seen_t env = {0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe_env, &env, &r) ==
            SHELL_DEP_OK &&
        env.count == 3 && env.present[0] && env.length[0] == 4 &&
        env.length[1] == 3 && env.length[2] == 4);
}

static void printf_writes_the_nearest_local_and_restores_the_parent(void) {
  const char *s = "f(){ local target; printf -v \"$1\" red; emit \"$target\"; "
                  "}; target=blue; f target; emit \"$target\"";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.scalar_output = true;
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 2 && !memcmp(s + seen.arg[0], "red", 3) &&
        !memcmp(s + seen.arg[1], "blue", 4));
  s = "printf -v PATH bad";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
  s = "printf -v 'x[1]' bad";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
}

static void printf_string_preserves_the_operand_source_not_the_format(void) {
  const char *s = "f(){ printf -v x '%s' \"$@\"; emit \"$x\"; }; f 'a b'; f; "
                  "test -z \"$x\"";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.scalar_output = true;
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(!r.status && seen.count == 2 && !memcmp(s + seen.arg[0], "a b", 3) &&
        seen.fields[1] == 1);
  s = "printf -v x '%s' a b";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
  s = "printf -v x '%n' target";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
}

static void printf_precision_truncates_bytes_not_characters(void) {
  const char *s = "printf -v x '%.2s' 'éé'; test \"$x\" = 'é' && emit \"$x\"";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.scalar_output = true;
  e.extended_loops = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_UTF8;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(!r.status && seen.count == 1 &&
        seen.arg[0] == (unsigned)(strstr(s, "éé") - s));
  s = "printf -v x '%100s' a";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
}

static void
printf_reuse_skips_empty_fields_without_concatenating_sources(void) {
  const char *s = "f(){ printf -v x '%.3s' \"$@\"; test \"$x\" = abc; }; f '' "
                  "abcd '' && emit ok";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.scalar_output = true;
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(!r.status && seen.count == 1);
  s = "printf -v x '%.2s' ab cd";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
}

static void printf_choices_bind_the_selected_target(void) {
  const char *s = "unset -v target; x=; printf -v \"${target:-sink}\" '%s' "
                  "\"${x:-yes}\"; emit \"$sink\"";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.scalar_output = true;
  e.extended_loops = true;
  e.parameter_choices = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 1 && !memcmp(s + seen.arg[0], "yes", 3));
}

static void printf_destination_may_be_a_live_array_element(void) {
  const char *s = "N=([2]=result); A=([1]=\"\" [4]=value); printf -v "
                  "\"${N[2]}\" '%s' \"${A[@]}\"; emit \"$result\"";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.scalar_output = true;
  e.extended_loops = true;
  e.indexed_arrays = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 1 && !memcmp(s + seen.arg[0], "value", 5));
}

static void dynamic_string_precision_consumes_its_own_argument(void) {
  const char *s = "f(){ printf -v x '%.*s' \"$1\" \"$2\"; }; f 2 abc; test "
                  "\"$x\" = ab && emit yes";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.scalar_output = true;
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 1 && !r.status);
  s = "printf -v x '%.*s' 08 data";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
}

static void printf_end_of_options_protects_dash_formats(void) {
  const char *s = "printf -v x -- -x; emit \"$x\"";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.scalar_output = true;
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 1 && !memcmp(s + seen.arg[0], "-x", 2));
  s = "printf -v x -x";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
}

static void local_list_freezes_names_before_installing_shadows(void) {
  const char *s = "f(){ local x \"$x\"; x=new; y=scratch; emit \"$y\"; }; x=y; "
                  "y=global; f; emit \"$y\"";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.scalar_output = true;
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 2 && !memcmp(s + seen.arg[0], "scratch", 7) &&
        !memcmp(s + seen.arg[1], "global", 6));
  s = "f(){ local x PATH; }; f";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
}

static void indirect_local_names_are_checked_after_expansion(void) {
  const char *s =
      "f(){ local \"$@\"; printf -v \"$1\" changed; emit \"$target\"; }; "
      "target=outside; f target other; emit \"$target\"";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.scalar_output = true;
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 2 && !memcmp(s + seen.arg[0], "changed", 7) &&
        !memcmp(s + seen.arg[1], "outside", 7));
  s = "f(){ local \"$@\"; }; f";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
  s = "f(){ local \"$1\"; }; f IFS";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
}

static void local_inherit_copies_before_callee_mutation(void) {
  const char *s =
      "f(){ local -I x; emit \"$x\"; x=inner; }; x=outer; f; emit \"$x\"";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.scalar_output = true;
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 2 && seen.arg[0] == seen.arg[1] &&
        !memcmp(s + seen.arg[0], "outer", 5));
  s = "f(){ local -I missing; }; f";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
}

static void local_export_exposes_printf_output_only_inside_the_frame(void) {
  const char *s = "f(){ local -x MODE; op; printf -v MODE red; op; }; f; op";
  shell_act_entry_t e = clean;
  e.scalar_output = true;
  shell_act_initial_t var = {.name = FIELD(14, 4), .absent = true};
  e.initial = &var;
  e.initial_count = 1;
  e.bank_size = strlen(s);
  env_seen_t env = {0};
  shell_act_report_t r;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe_env, &env, &r) ==
            SHELL_DEP_OK &&
        env.count == 3 && !env.present[0] && env.present[1] &&
        env.length[1] == 3 && !env.present[2]);
}

static void negated_output_assignment_is_not_rolled_back(void) {
  const char *s = "f(){ ! local x || ! printf -v x red || emit \"$x\"; }; "
                  "x=blue; f; emit \"$x\"";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.scalar_output = true;
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 2 && !memcmp(s + seen.arg[0], "red", 3) &&
        !memcmp(s + seen.arg[1], "blue", 4));
}

static void output_policy_compares_actual_writer_and_target_owner(void) {
  const char *s = "f(){ local x; printf -v \"$1\" red; }; f x";
  shell_act_entry_t e = clean;
  e.scalar_output = true;
  sg_act_scalar_write_t policy = {0};
  sg_act_rule_t rule = {.write = &policy};
  policy.local_only = true;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "f(){ printf -v \"$1\" red; }; g(){ local x; f x; }; g";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_WRITE_ESCAPE);
  CHECK(got.write_name.length == 1 && s[got.write_name.start] == 'x');
}

static void output_policy_requires_the_resolved_name(void) {
  const char *s = "x=temp; printf -v \"$x\" ok";
  shell_act_entry_t e = clean;
  e.scalar_output = true;
  sg_act_scalar_write_t policy = {0};
  sg_act_rule_t rule = {.write = &policy};
  policy.destination = (sg_effect_operand_bytes_t){"temp", 4};
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "x=other; printf -v \"$x\" ok";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_WRITE_NAME);
  CHECK(got.write_name.start == 2);
}

static void exported_shadow_is_not_private_output(void) {
  const char *s = "f(){ local x; printf -v x red; }; f";
  shell_act_entry_t e = clean;
  e.scalar_output = true;
  sg_act_scalar_write_t policy = {0};
  sg_act_rule_t rule = {.write = &policy};
  policy.private_only = true;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "f(){ local -x x; printf -v x red; }; f";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_WRITE_EXPORTED);
}

static void output_budget_counts_actual_bytes_not_characters(void) {
  const char *s = "printf -v x '%.2s' 'éé'";
  shell_act_entry_t e = clean;
  e.scalar_output = true;
  sg_act_scalar_write_t policy = {0};
  sg_act_rule_t rule = {.write = &policy};
  policy.limited = true;
  policy.max_bytes = 3;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "printf -v x '%s' 'éé'";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_WRITE_SIZE);
}

static void format_origin_not_equal_format_text(void) {
  const char *s = "x='%s'; printf -v y '%s' \"$x\"";
  shell_act_entry_t e = clean;
  e.scalar_output = true;
  sg_act_scalar_write_t policy = {0};
  sg_act_rule_t rule = {.write = &policy};
  sg_act_mark_t mark = {FIELD(3, 2), 1};
  sg_act_data_t data = {.marks = &mark, .count = 1};
  rule.data = &data;
  policy.deny_format = 1;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "x='%s'; printf -v y \"$x\" ok";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_WRITE_FORMAT);
}

static void precision_removes_only_unemitted_marked_bytes(void) {
  const char *s = "x=abXY; printf -v y '%.2s' \"$x\"";
  shell_act_entry_t e = clean;
  e.scalar_output = true;
  sg_act_scalar_write_t policy = {0};
  sg_act_rule_t rule = {.write = &policy};
  sg_act_mark_t mark = {FIELD(4, 2), 1};
  sg_act_data_t data = {.marks = &mark, .count = 1};
  rule.data = &data;
  policy.deny_value = 1;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "x=abXY; printf -v y '%.3s' \"$x\"";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_WRITE_VALUE);
}

static void capture_projection_preserves_interior_bytes_and_rejects_nul(void) {
  const char bank[] = "a\nb\r\n\n\0";
  shell_source_span_t value = FIELD(50, 5);
  unsigned lost = 0;
  CHECK(shell_act_capture(bank, 7, FIELD(0, 6), &value, &lost) ==
            SHELL_DEP_OK &&
        lost == 2 && value.start == 0 && value.length == 4);
  CHECK(shell_act_capture(bank, 7, FIELD(4, 2), &value, &lost) ==
            SHELL_DEP_OK &&
        lost == 2 && !value.length && value.start == 4);
  CHECK(shell_act_capture(bank, 7, FIELD(2, 5), &value, &lost) ==
        SHELL_DEP_EUNMODELED);
  CHECK(shell_act_capture(bank, 7, FIELD(8, 0), &value, &lost) ==
        SHELL_DEP_EUNMODELED);
  CHECK(shell_act_capture(bank, 7, FIELD(1, 0), &value, &lost) ==
            SHELL_DEP_OK &&
        !lost && !value.length);
}

static void capture_trims_the_entire_final_run_not_the_interior(void) {
  const char *s =
      "x=$(printf '%s' 'a\nb\n\n'); test \"$x\" = 'a\nb' && emit yes";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.scalar_output = true;
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(r.captures == 1 && r.trimmed == 2 && seen.count == 1 && !r.status);
  s = "x=$(printf a; printf b)";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
  s = "x=$(printf -v x red)";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
  s = "x=$(printf a) cmd";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
}

static void format_escape_loss_is_added_to_actual_argument_newlines(void) {
  const char *s =
      "x=$(printf 'row\\n\\n'); y=$(printf '%s\\n' 'a\n'); z=$(printf '\\n'); "
      "test \"$x\" = row && test \"$y\" = a && test -z \"$z\"";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.scalar_output = true;
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(r.captures == 3 && r.trimmed == 5 && !r.status);
  s = "x=$(printf '%s\\n' a b)";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
}

static void significant_newlines_are_checked_before_later_writes(void) {
  const char *s = "x=$(printf row)";
  shell_act_entry_t e = clean;
  e.scalar_output = true;
  sg_act_scalar_write_t policy = {0};
  sg_act_rule_t rule = {.write = &policy};
  policy.lossless = true;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "x=$(printf 'row\\n'); x=ok";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_WRITE_TRIM);
  CHECK(got.report.trimmed == 1);
}

static void quoted_capture_preserves_spaces_and_interior_lines(void) {
  const char *s = "x=\"$(printf '%s\\n' 'a b\nc')\"; emit \"$x\"";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.scalar_output = true;
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(r.captures == 1 && r.trimmed == 1 && seen.fields[0] == 1 &&
        !memcmp(s + seen.arg[0], "a b\nc", 5));
  s = "x=\"$(printf one)\"tail";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
  s = "x=\"$(printf a)$(printf b)\"";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
}

static void local_capture_can_read_the_outer_destination(void) {
  const char *s =
      "f(){ local x=$(printf '%.2s' \"$x\"); test \"$x\" = ab && emit inner; "
      "}; export x=$(printf abc); f; test \"$x\" = abc && emit outer";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.scalar_output = true;
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(r.captures == 2 && seen.count == 2 && !r.status);
  s = "local x=$(printf row)";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
}

static void capture_reads_only_selected_cells_and_defaults(void) {
  const char *s = "A=([2]=two [8]=eight); for i in \"${!A[@]}\"; do x=$(printf "
                  "'%s\\n' \"${A[i]}\"); emit \"$x\"; done; unset -v y; "
                  "x=$(printf '%s' \"${y:-missing}\"); emit \"$x\"";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.scalar_output = true;
  e.extended_loops = true;
  e.parameter_choices = true;
  e.indexed_arrays = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(r.captures == 3 && r.trimmed == 2 && seen.count == 3 &&
        !memcmp(s + seen.arg[1], "eight", 5) &&
        !memcmp(s + seen.arg[2], "missing", 7));
}

static void capture_double_dash_keeps_dash_led_literal(void) {
  const char *s = "x=$(printf -- '-x\\n'); emit \"$x\"";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.scalar_output = true;
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(r.trimmed == 1 && seen.count == 1 && !memcmp(s + seen.arg[0], "-x", 2));
  s = "x=$(printf --)";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
}

static void assignment_substitution_preserves_nonzero_output_and_status(void) {
  const char *s = "x=$(fetch) || emit \"$x\"row\n\n";
  unsigned n = 23;
  shell_act_entry_t e = clean;
  e.scalar_output = true;
  e.bank_size = strlen(s);
  st_policy_t *p = shape("fetch"), *b = shape("emit row");
  sg_act_output_t output = {.bytes = FIELD(n, 5)};
  sg_act_form_t f[] = {{.shape = p, .output = &output}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  f[0].raw = 7;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH &&
        (got.report.requests == 2 && got.report.captures == 1 &&
         got.report.trimmed == 2 && !got.report.status));
  f[0].output = NULL;
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_UNKNOWN);
  f[0].output = &output;
  output.bytes.length = 6;
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
  st_policy_free(b);
}

static void capture_failure_never_borrows_success_bytes(void) {
  const char *s =
      "if x=$(fetch); then test \"$x\" = yes; else test \"$x\" = no; fiyesno";
  unsigned n = 60;
  shell_act_entry_t e = clean;
  e.scalar_output = true;
  e.bank_size = strlen(s);
  st_policy_t *p = shape("fetch"), *b = shape("emit *");
  sg_act_output_t output = {.bytes = FIELD(n, 5)};
  sg_act_form_t f[] = {{.shape = p, .output = &output}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  e.extended_loops = true;
  output.bytes.length = 3;
  output.separate_failure = true;
  output.failure = FIELD(n + 3, 2);
  f[0].alternative = true;
  f[0].other = 3;
  sg_act_paths_t got = sg_act_paths(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH &&
        (got.complete && got.routes == 2 && got.normal[0] == 1));
  output.separate_failure = false;
  CHECK(sg_act_paths(s, n, &e, &rule).normal[0] == 3);
  st_policy_free(p);
  st_policy_free(b);
}

static void capture_output_can_retain_argument_origin(void) {
  const char *s = "f(){ x=$(fetch \"$1\"); emit \"$x\"; }; f blue";
  unsigned n = 42;
  shell_act_entry_t e = clean;
  e.scalar_output = true;
  e.bank_size = strlen(s);
  st_policy_t *p = shape("fetch *"), *b = shape("emit blue");
  sg_act_output_t output = {.bytes = FIELD(n, 0)};
  sg_act_form_t f[] = {{.shape = p, .output = &output}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  output.field = 1;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH &&
        (got.report.calls == 1 && got.report.requests == 2));
  output.field = 2;
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
  st_policy_free(b);
}

static void declaration_success_is_distinct_from_producer_success(void) {
  const char *s = "f(){ local x=$(fetch) && emit \"$x\"; }; x=blue; f; test "
                  "\"$x\" = bluered";
  unsigned n = 66;
  shell_act_entry_t e = clean;
  e.scalar_output = true;
  e.bank_size = strlen(s);
  st_policy_t *p = shape("fetch"), *b = shape("emit red");
  sg_act_output_t output = {.bytes = FIELD(n, 3)};
  sg_act_form_t f[] = {{.shape = p, .output = &output}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  e.extended_loops = true;
  f[0].raw = 9;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH &&
        (got.report.requests == 2 && !got.report.status));
  st_policy_free(p);
  st_policy_free(b);
}

static void masked_capture_policy_keeps_original_raw_byte(void) {
  const char *s = "f(){ local x=$(fetch); }; fbytes";
  unsigned n = 27;
  shell_act_entry_t e = clean;
  e.scalar_output = true;
  e.bank_size = strlen(s);
  st_policy_t *p = shape("fetch"), *b = shape("emit *");
  sg_act_output_t output = {.bytes = FIELD(n, 5)};
  sg_act_form_t f[] = {{.shape = p, .output = &output}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  f[0].raw = 7;
  sg_act_scalar_write_t w = {0};
  rule.write = &w;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (!got.report.status));
  w.forbid_masking = true;
  got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_WRITE_MASKED && got.prior_status == 7 &&
        !got.report.status);
  st_policy_free(p);
  st_policy_free(b);
}

static void three_way_query_distinguishes_empty_from_failure(void) {
  const char *s = "x=$(fetch); case $? in 0) test \"$x\" = row;; 1) test -z "
                  "\"$x\";; *) test \"$x\" = err;; esacrowerr";
  unsigned n = 87;
  shell_act_entry_t e = clean;
  e.scalar_output = true;
  e.bank_size = strlen(s);
  st_policy_t *p = shape("fetch"), *b = shape("emit *");
  sg_act_output_t output = {.bytes = FIELD(n, 6)};
  sg_act_form_t f[] = {{.shape = p, .output = &output}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  e.case_dispatch = e.extended_loops = true;
  sg_act_outcomes_t all = {{7}};
  f[0].outcomes = &all;
  sg_act_output_case_t rows[] = {{.statuses = {{1}}, .bytes = FIELD(n, 3)},
                                 {.statuses = {{2}}, .bytes = FIELD(n, 0)},
                                 {.statuses = {{4}}, .bytes = FIELD(n + 3, 3)}};
  output.cases = rows;
  output.case_count = 3;
  sg_act_paths_t got = sg_act_paths(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH &&
        (got.complete && got.routes == 3 && got.normal[0] == 1));
  rows[1].statuses.bits[0] = 6;
  CHECK(sg_act_paths(s, n, &e, &rule).status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
  st_policy_free(b);
}

static void entry_getter_can_restore_each_distinct_snapshot(void) {
  const char *s = "x=$(fetch); emit \"$x\"bluegreen";
  unsigned n = 21;
  shell_act_entry_t e = clean;
  e.scalar_output = true;
  e.bank_size = strlen(s);
  st_policy_t *p = shape("fetch"), *b = shape("emit *");
  sg_act_output_t output = {.bytes = FIELD(n, 9)};
  sg_act_form_t f[] = {{.shape = p, .output = &output}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  uint64_t worlds[] = {0, 1};
  sg_act_service_t service = {.worlds = worlds, .world_count = 2, .restore = 1};
  rule.service = &service;
  sg_act_item_t items[] = {{.name = {"blue", 4}, .set = 1},
                           {.name = {"green", 5}, .clear = 1}};
  sg_act_change_t setter = {.items = items, .item_count = 2, .field = 1},
                  getter = {.clear = 1};
  f[0].change = &getter;
  f[1].change = &setter;
  output.bytes.length = 4;
  output.alternate = FIELD(n + 4, 5);
  output.when = 1;
  sg_act_paths_t got = sg_act_paths(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (got.routes == 2 && got.complete));
  output.when = 0;
  CHECK(sg_act_paths(s, n, &e, &rule).witness.finding ==
        SG_ACT_SERVICE_RESTORE);
  st_policy_free(p);
  st_policy_free(b);
}

static void captured_environment_observes_export_visibility(void) {
  const char *s = "x=$(fetch); emit \"$x\"MODEblue";
  unsigned n = 21;
  shell_act_entry_t e = clean;
  e.scalar_output = true;
  e.bank_size = strlen(s);
  st_policy_t *p = shape("fetch"), *b = shape("emit blue");
  sg_act_output_t output = {.bytes = FIELD(n, 8)};
  sg_act_form_t f[] = {{.shape = p, .output = &output}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  shell_act_initial_t init = {
      .name = FIELD(n, 4), .value = FIELD(n + 4, 4), .exported = true};
  e.initial = &init;
  e.initial_count = 1;
  output.environment = (sg_effect_operand_bytes_t){"MODE", 4};
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (got.report.requests == 2));
  init.exported = false;
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_UNKNOWN);
  output.absent_known = true;
  output.alternate = FIELD(n + 4, 4);
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_NO_MATCH);
  st_policy_free(p);
  st_policy_free(b);
}

static void capture_budget_charges_bytes_discarded_by_the_shell(void) {
  const char *s = "f(){ x=$(fetch); }; f; f; y=$(printf 'a\\n')a\n\n";
  unsigned n = 43;
  shell_act_entry_t e = clean;
  e.scalar_output = true;
  e.bank_size = strlen(s);
  st_policy_t *p = shape("fetch"), *b = shape("emit *");
  sg_act_output_t output = {.bytes = FIELD(n, 3)};
  sg_act_form_t f[] = {{.shape = p, .output = &output}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_scalar_write_t w = {.bound_capture = true, .capture_limit = 8};
  rule.write = &w;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH &&
        (got.report.trimmed == 5 && got.report.captured_bytes == 8));
  w.capture_limit = 7;
  CHECK(sg_act_evaluate(s, n, &e, &rule).finding == SG_ACT_WRITE_BUDGET);
  st_policy_free(p);
  st_policy_free(b);
}

static void
missing_string_and_explicit_empty_do_not_share_supply_evidence(void) {
  const char *s = "printf -v x '%s' ''";
  shell_act_entry_t e = clean;
  e.scalar_output = true;
  sg_act_scalar_write_t policy = {0};
  sg_act_rule_t rule = {.write = &policy};
  policy.complete_format = true;
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_NO_MATCH);
  s = "printf -v x '%s'";
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_WRITE_ARGUMENT);
}

static void capture_receipt_is_not_an_equal_reassignment(void) {
  const char *s = "x=$(fetch); y=$x; emit \"$y\"row";
  unsigned n = 27;
  shell_act_entry_t e = clean;
  e.scalar_output = true;
  e.bank_size = strlen(s);
  st_policy_t *p = shape("fetch"), *b = shape("emit *");
  sg_act_output_t output = {.bytes = FIELD(n, 3)};
  sg_act_form_t f[] = {{.shape = p, .output = &output}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_receipt_t need = {.field = 1, .family = 7};
  f[1].receipt = &need;
  output.family = 7;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (got.report.requests >= 2));
  s = "x=$(fetch); x=row; emit \"$x\"row";
  n = (unsigned)strlen(s) - 3;
  e.bank_size = strlen(s);
  output.bytes.start = n;
  got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_RECEIPT_ORIGIN);
  st_policy_free(p);
  st_policy_free(b);
}

static void capture_use_checks_raw_result_even_if_declaration_masked_it(void) {
  const char *s = "export x=$(fetch); emit \"$x\"row";
  unsigned n = 28;
  shell_act_entry_t e = clean;
  e.scalar_output = true;
  e.bank_size = strlen(s);
  st_policy_t *p = shape("fetch"), *b = shape("emit *");
  sg_act_output_t output = {.bytes = FIELD(n, 3)};
  sg_act_form_t f[] = {{.shape = p, .output = &output}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_receipt_t need = {.field = 1, .family = 7};
  f[1].receipt = &need;
  output.family = 7;
  sg_act_outcomes_t zero = {{1}};
  need.accepted = &zero;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (got.report.requests >= 2));
  s = "export x=$(fetch); emit \"$x\"row";
  n = (unsigned)strlen(s) - 3;
  e.bank_size = strlen(s);
  output.bytes.start = n;
  f[0].raw = 9;
  got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_RECEIPT_STATUS);
  CHECK(got.prior_status == 9 && !got.report.status);
  st_policy_free(p);
  st_policy_free(b);
}

static void capture_receipts_do_not_transfer_across_keys(void) {
  const char *s = "x=$(fetch A); emit A \"$x\"row";
  unsigned n = 25;
  shell_act_entry_t e = clean;
  e.scalar_output = true;
  e.bank_size = strlen(s);
  st_policy_t *p = shape("fetch *"), *b = shape("emit * *");
  sg_act_output_t output = {.bytes = FIELD(n, 3)};
  sg_act_form_t f[] = {{.shape = p, .output = &output}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_receipt_t need = {.field = 1, .family = 7};
  f[1].receipt = &need;
  output.family = 7;
  need.field = 2;
  need.same_key = true;
  f[0].key = f[1].key = 1;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (got.report.requests >= 2));
  s = "x=$(fetch A); emit B \"$x\"row";
  n = (unsigned)strlen(s) - 3;
  e.bank_size = strlen(s);
  output.bytes.start = n;
  got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_RECEIPT_KEY);
  st_policy_free(p);
  st_policy_free(b);
}

static void capture_refresh_is_scoped_to_the_same_key(void) {
  const char *s = "x=$(fetch A); y=$(fetch B); emit A \"$x\"row";
  unsigned n = 39;
  shell_act_entry_t e = clean;
  e.scalar_output = true;
  e.bank_size = strlen(s);
  st_policy_t *p = shape("fetch *"), *b = shape("emit * *");
  sg_act_output_t output = {.bytes = FIELD(n, 3)};
  sg_act_form_t f[] = {{.shape = p, .output = &output}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_receipt_t need = {.field = 1, .family = 7};
  f[1].receipt = &need;
  output.family = 7;
  need.latest = true;
  need.field = 2;
  need.same_key = true;
  f[0].key = f[1].key = 1;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (got.report.requests >= 2));
  s = "x=$(fetch A); y=$(fetch A); emit A \"$x\"row";
  n = (unsigned)strlen(s) - 3;
  e.bank_size = strlen(s);
  output.bytes.start = n;
  got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_RECEIPT_STALE);
  CHECK(got.other_ordinal == 1);
  st_policy_free(p);
  st_policy_free(b);
}

static void receipt_coordinates_follow_shifted_and_replaced_arguments(void) {
  const char *s = "f(){ shift; set -- \"$@\" tail; y=\"$1\"; emit \"$y\"; }; "
                  "x=$(fetch); f skip \"$x\"row";
  unsigned n = 75;
  shell_act_entry_t e = clean;
  e.scalar_output = true;
  e.bank_size = strlen(s);
  st_policy_t *p = shape("fetch"), *b = shape("emit *");
  sg_act_output_t output = {.bytes = FIELD(n, 3)};
  sg_act_form_t f[] = {{.shape = p, .output = &output}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_receipt_t need = {.field = 1, .family = 7};
  f[1].receipt = &need;
  output.family = 7;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (got.report.requests >= 2));
  s = "f(){ shift; set -- row; emit \"$1\"; }; x=$(fetch); f skip \"$x\"row";
  n = (unsigned)strlen(s) - 3;
  e.bank_size = strlen(s);
  output.bytes.start = n;
  got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_RECEIPT_ORIGIN);
  st_policy_free(p);
  st_policy_free(b);
}

static void loop_receipt_follows_snapshot_not_rebound_source(void) {
  const char *s =
      "x=$(fetch); for i in \"$x\" \"$x\"; do x=row; emit \"$i\"; donerow";
  unsigned n = 57;
  shell_act_entry_t e = clean;
  e.scalar_output = true;
  e.bank_size = strlen(s);
  st_policy_t *p = shape("fetch"), *b = shape("emit *");
  sg_act_output_t output = {.bytes = FIELD(n, 3)};
  sg_act_form_t f[] = {{.shape = p, .output = &output}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_receipt_t need = {.field = 1, .family = 7};
  f[1].receipt = &need;
  output.family = 7;
  e.extended_loops = true;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (got.report.requests >= 2));
  s = "x=$(fetch); for i in \"$x\" row; do emit \"$i\"; donerow";
  n = (unsigned)strlen(s) - 3;
  e.bank_size = strlen(s);
  output.bytes.start = n;
  got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_RECEIPT_ORIGIN);
  CHECK(got.ordinal == 2);
  st_policy_free(p);
  st_policy_free(b);
}

static void receipt_from_prior_iteration_cannot_authorize_next_pass(void) {
  const char *s =
      "f(){ emit \"$x\"; }; for i in a b; do x=$(fetch); f; donerow";
  unsigned n = 55;
  shell_act_entry_t e = clean;
  e.scalar_output = true;
  e.bank_size = strlen(s);
  st_policy_t *p = shape("fetch"), *b = shape("emit *");
  sg_act_output_t output = {.bytes = FIELD(n, 3)};
  sg_act_form_t f[] = {{.shape = p, .output = &output}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_receipt_t need = {.field = 1, .family = 7};
  f[1].receipt = &need;
  output.family = 7;
  e.extended_loops = true;
  need.same_pass = true;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (got.report.requests >= 2));
  s = "f(){ emit \"$x\"; }; for i in a b; do if test \"$i\" = a; then "
      "x=$(fetch); fi; f; donerow";
  n = (unsigned)strlen(s) - 3;
  e.bank_size = strlen(s);
  output.bytes.start = n;
  got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_RECEIPT_PASS);
  CHECK(got.ordinal == 2);
  st_policy_free(p);
  st_policy_free(b);
}

static void
capture_use_checks_dynamic_activation_not_definition_identity(void) {
  const char *s = "f(){ x=$(fetch); emit \"$x\"; }; f; frow";
  unsigned n = 35;
  shell_act_entry_t e = clean;
  e.scalar_output = true;
  e.bank_size = strlen(s);
  st_policy_t *p = shape("fetch"), *b = shape("emit *");
  sg_act_output_t output = {.bytes = FIELD(n, 3)};
  sg_act_form_t f[] = {{.shape = p, .output = &output}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_receipt_t need = {.field = 1, .family = 7};
  f[1].receipt = &need;
  output.family = 7;
  e.extended_loops = true;
  need.same_call = true;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (got.report.requests >= 2));
  s = "f(){ if test \"$1\" = a; then x=$(fetch); else emit \"$x\"; fi; }; f a; "
      "f brow";
  n = (unsigned)strlen(s) - 3;
  e.bank_size = strlen(s);
  output.bytes.start = n;
  got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_RECEIPT_CALL);
  need.same_call = false;
  need.latest = true;
  s = "f(){ y=$(fetch); }; x=$(fetch); f & wait; emit \"$x\"row";
  n = (unsigned)strlen(s) - 3;
  output.bytes.start = n;
  e.bank_size = strlen(s);
  e.fixed_jobs = true;
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
  st_policy_free(b);
}

static void
raw_read_uses_decoder_offsets_including_empty_and_partial_fields(void) {
  const char bank[] = "xxA::B\nC:D";
  shell_record_reader_t q = {
      .delimiter = '\n', .raw = true, .target_count = 3, .ifs = {":", 1}};
  shell_act_record_t row;
  CHECK(shell_act_scan(bank, 10, FIELD(2, 8), 0, &q, &row) == SHELL_DEP_OK &&
        !row.status && row.next == 5 && row.count == 3 &&
        row.fields[0].start == 2 && !row.fields[1].length &&
        row.fields[2].start == 5);
  CHECK(shell_act_scan(bank, 10, FIELD(2, 8), row.next, &q, &row) ==
            SHELL_DEP_OK &&
        row.status == 1 && row.start == 5 && row.next == 8 &&
        row.fields[1].start == 9 && !row.fields[2].length);
  CHECK(shell_act_scan(bank, 10, FIELD(2, 9), 0, &q, &row) ==
            SHELL_DEP_EUNMODELED &&
        row.next == 8);
}

static void feed_identity_survives_duplication_and_fresh_opens(void) {
  const char *s = "queuequeueA";
  shell_act_feed_t feeds[] = {{.fd = 0, .bytes = FIELD(10, 1)},
                              {.path = FIELD(0, 5), .bytes = FIELD(10, 1)}};
  shell_act_fd_t fd = {.origin = 1, .readable = true};
  unsigned hit = 4;
  CHECK(shell_act_feed(s, 11, feeds, 2, &fd, &hit) == SHELL_DEP_OK && hit == 0);
  fd = (shell_act_fd_t){.mode = SHELL_ACT_INPUT,
                        .origin = 11,
                        .path = FIELD(5, 5),
                        .readable = true};
  CHECK(shell_act_feed(s, 11, feeds, 2, &fd, &hit) == SHELL_DEP_OK && hit == 1);
  feeds[0] = feeds[1];
  CHECK(shell_act_feed(s, 11, feeds, 2, &fd, &hit) == SHELL_DEP_EUNMODELED);
}

static void input_demands_share_duplicate_cursors_not_fresh_opens(void) {
  const char *s = "( scan ); scan <&0A";
  unsigned n = 18;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 1)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size = sizeof("( scan ); scan <&0A") - 1u;
  st_policy_t *p = shape("scan"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  e.subshells = true;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH &&
        (got.consumed == 1 && got.report.requests == 2));
  f[0].consume = NULL;
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
  st_policy_free(b);
}

static void record_consumption_includes_empty_lines_and_partial_tails(void) {
  const char *s = "scan; scan; scanA\n\nBC";
  unsigned n = 16;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 5)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size = sizeof("scan; scan; scanA\n\nBC") - 1u;
  st_policy_t *p = shape("scan"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  take.records = true;
  take.delimiter = '\n';
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH &&
        (got.consumed == 5 && got.report.requests == 3));
  st_policy_free(p);
  st_policy_free(b);
}

static void successful_tool_result_is_not_a_full_read(void) {
  const char *s = "scan; scanabcd";
  unsigned n = 10;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 4)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size = sizeof("scan; scanabcd") - 1u;
  st_policy_t *p = shape("scan"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  take.require_full = true;
  take.count = 2;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (got.consumed == 4));
  take.count = 3;
  got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_CONSUME_SHORT && got.ordinal == 1 &&
        !got.report.status);
  st_policy_free(p);
  st_policy_free(b);
}

static void offset_belongs_to_the_inherited_description(void) {
  const char *s = "scan <&0abcdef";
  unsigned n = 8;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 6)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size = sizeof("scan <&0abcdef") - 1u;
  st_policy_t *p = shape("scan"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  feed.offset = 4;
  take.count = 5;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (got.consumed == 2));
  feed.offset = 7;
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
  st_policy_free(b);
}

static void scan_restarts_need_independent_open_descriptions(void) {
  const char *s = "scan <data; scan <dataabcdef";
  unsigned n = 22;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 6)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size = sizeof("scan <data; scan <dataabcdef") - 1u;
  st_policy_t *p = shape("scan"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  feed.path = FIELD(6, 4);
  take.check_start = true;
  take.count = 6;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (got.consumed == 12));
  s = "{ scan <&3; scan <&3; } 3<dataabcdef";
  n = (unsigned)strlen(s) - 6;
  e.bank_size = strlen(s);
  feed.path = FIELD(n - 4, 4);
  feed.bytes.start = n;
  got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_CONSUME_START && got.ordinal == 1);
  st_policy_free(p);
  st_policy_free(b);
}

static void failed_consumer_can_advance_a_partial_prefix(void) {
  const char *s = "! scan; scanabc";
  unsigned n = 12;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 3)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size = sizeof("! scan; scanabc") - 1u;
  st_policy_t *p = shape("scan"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  take.separate_failure = true;
  take.failure_count = 2;
  f[0].raw = 3;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH &&
        (got.consumed == 3 && got.report.status == 3));
  take.require_full = true;
  f[0].alternative = true;
  f[0].other = 0;
  CHECK(sg_act_paths(s, n, &e, &rule).witness.finding == SG_ACT_CONSUME_SHORT);
  st_policy_free(p);
  st_policy_free(b);
}

static void rewind_needs_a_capability_not_just_finite_bytes(void) {
  const char *s = "scan; scan <&0abc";
  unsigned n = 14;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 3)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size = sizeof("scan; scan <&0abc") - 1u;
  st_policy_t *p = shape("scan"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  feed.seekable = true;
  take.rewind = take.check_start = true;
  take.count = 3;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (got.consumed == 6));
  feed.seekable = false;
  CHECK(sg_act_evaluate(s, n, &e, &rule).finding == SG_ACT_CONSUME_SEEK);
  st_policy_free(p);
  st_policy_free(b);
}

static void complete_scan_requires_exhaustion_even_on_success(void) {
  const char *s = "scanA\nB";
  unsigned n = 4;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 3)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size = sizeof("scanA\nB") - 1u;
  st_policy_t *p = shape("scan"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  take.records = true;
  take.delimiter = '\n';
  take.require_end = true;
  take.count = 2;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (got.consumed == 3));
  take.count = 1;
  CHECK(sg_act_evaluate(s, n, &e, &rule).finding == SG_ACT_CONSUME_TAIL);
  st_policy_free(p);
  st_policy_free(b);
}

static void
activation_read_preserves_partial_assignment_and_consumed_status(void) {
  const char *s = "IFS= read -r a; IFS= read -r b || emit \"$b\"first\nlast";
  unsigned n = 43;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 10)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size =
      sizeof("IFS= read -r a; IFS= read -r b || emit \"$b\"first\nlast") - 1u;
  st_policy_t *p = shape("scan"), *b = shape("emit last");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH &&
        (got.report.record_reads == 2 && got.report.record_failures == 1 &&
         got.report.record_bytes == 10 && got.report.requests == 1 &&
         !got.report.status));
  io.inputs = NULL;
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
  st_policy_free(b);
}

static void read_setup_failure_retains_the_old_value_and_cursor(void) {
  const char *s = "x=old; IFS= read -r x <bad || emit \"$x\"; IFS= read -r y "
                  "<&0 && test \"$y\" = rowrow\n";
  unsigned n = 78;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 4)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size = sizeof("x=old; IFS= read -r x <bad || emit \"$x\"; IFS= read "
                       "-r y <&0 && test \"$y\" = rowrow\n") -
                1u;
  st_policy_t *p = shape("scan"), *b = shape("emit old");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH &&
        (got.report.record_reads == 1 && got.report.setup_failures == 1 &&
         got.report.requests == 1 && !got.report.status));
  st_policy_free(p);
  st_policy_free(b);
}

static void temporary_read_separator_does_not_change_the_next_read(void) {
  const char *s = "IFS=: read -r a b; read -r c d; test \"$b\" = B && test "
                  "\"$c\" = C && test \"$d\" = DA:B\n C  D \n";
  unsigned n = 79;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 11)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size = sizeof("IFS=: read -r a b; read -r c d; test \"$b\" = B && "
                       "test \"$c\" = C && test \"$d\" = DA:B\n C  D \n") -
                1u;
  st_policy_t *p = shape("scan"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  inputs.known_ifs = true;
  inputs.ifs = (shell_record_bytes_t){" \t\n", 3};
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH &&
        (got.report.record_reads == 2 && !got.report.status));
  inputs.known_ifs = false;
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
  st_policy_free(b);
}

static void nul_and_ascii_delimiters_keep_offsets_and_empty_records(void) {
  const char *s =
      "IFS= read -r -d '' a; IFS= read -r -d : b; IFS= read -r -d : c; test "
      "\"$a\" = aa && test -z \"$b\" && test \"$c\" = ccaa\000:cc:";
  unsigned n = 112;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 7)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size =
      sizeof(
          "IFS= read -r -d '' a; IFS= read -r -d : b; IFS= read -r -d : c; "
          "test \"$a\" = aa && test -z \"$b\" && test \"$c\" = ccaa\000:cc:") -
      1u;
  st_policy_t *p = shape("scan"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH &&
        (got.report.record_reads == 3 && got.report.record_bytes == 7 &&
         !got.report.status));
  st_policy_free(p);
  st_policy_free(b);
}

static void counted_reads_share_the_active_character_mode(void) {
  const char *s = "IFS= read -r -n 1 x; IFS= read -r -N 2 y; test \"$x\" = 'é' "
                  "&& test \"$y\" = '\nz'é\nz";
  unsigned n = (unsigned)strlen(s) - 4;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 4)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size = sizeof("IFS= read -r -n 1 x; IFS= read -r -N 2 y; test \"$x\" "
                       "= 'é' && test \"$y\" = '\nz'é\nz") -
                1u;
  st_policy_t *p = shape("scan"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_UTF8;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH &&
        (got.report.record_reads == 2 && got.report.record_bytes == 4 &&
         !got.report.status));
  st_policy_free(p);
  st_policy_free(b);
}

static void read_redirect_numbers_never_become_option_values(void) {
  const char *s = "IFS= read -r -u 3 x 3<data; test \"$x\" = abcabc\n";
  unsigned n = 43;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 4)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size =
      sizeof("IFS= read -r -u 3 x 3<data; test \"$x\" = abcabc\n") - 1u;
  st_policy_t *p = shape("scan"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  feed.path = FIELD((unsigned)(strstr(s, "data") - s), 4);
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH &&
        (got.report.record_reads == 1 && got.report.opens == 1 &&
         !got.report.status));
  s = "IFS= read -r -u 3<dataabc";
  n = (unsigned)strlen(s) - 3;
  e.bank_size = strlen(s);
  feed.path = FIELD(n - 4, 4);
  feed.bytes = FIELD(n, 3);
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
  st_policy_free(b);
}

static void unterminated_queue_row_can_recover_through_bracket_guard(void) {
  const char *s =
      "while IFS= read -r x || [[ -n $x ]]; do emit \"$x\"; doneA\nB";
  unsigned n = 55;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 3)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size =
      sizeof("while IFS= read -r x || [[ -n $x ]]; do emit \"$x\"; doneA\nB") -
      1u;
  st_policy_t *p = shape("scan"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH &&
        (got.report.requests == 2 && got.report.iterations == 2 &&
         got.report.record_failures == 2 && got.report.record_reads == 3 &&
         !got.report.status));
  st_policy_free(p);
  st_policy_free(b);
}

static void implicit_reply_is_a_real_ordinary_binding(void) {
  const char *s = "read -r; emit \"$REPLY\" A B \n";
  unsigned n = 22;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 6)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size = sizeof("read -r; emit \"$REPLY\" A B \n") - 1u;
  st_policy_t *p = shape("scan"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  inputs.reply = FIELD((unsigned)(strstr(s, "REPLY") - s), 5);
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH &&
        (got.report.record_reads == 1 && !got.report.status));
  inputs.reply = FIELD(0, 5);
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
  st_policy_free(b);
}

static void nonraw_reads_do_not_copy_ambiguous_decoded_origins(void) {
  const char *s =
      "IFS=: read a b; test \"$a\" = raw && test \"$b\" = lineraw:line\n";
  unsigned n = 51;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 9)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size =
      sizeof(
          "IFS=: read a b; test \"$a\" = raw && test \"$b\" = lineraw:line\n") -
      1u;
  st_policy_t *p = shape("scan"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH &&
        (!got.report.status && got.report.record_bytes == 9));
  s = "IFS= read aX\\ Y\n";
  n = (unsigned)strlen(s) - 5;
  e.bank_size = strlen(s);
  feed.bytes = FIELD(n, 5);
  CHECK(sg_act_evaluate(s, n, &e, &rule).status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
  st_policy_free(b);
}

static void queue_coverage_detects_rows_taken_by_a_worker(void) {
  const char *s =
      "while IFS= read -r x || [[ -n $x ]]; do emit \"$x\"; doneA\nB\n";
  unsigned n = 55;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 4)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size =
      sizeof(
          "while IFS= read -r x || [[ -n $x ]]; do emit \"$x\"; doneA\nB\n") -
      1u;
  st_policy_t *p = shape("scan"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_queue_t queue = {.delimiter = '\n'};
  rule.queue = &queue;
  queue.require_reads = true;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  none.count = 1;
  none.records = true;
  none.delimiter = '\n';
  got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_QUEUE_SKIP);
  CHECK(got.row == 2 && got.read_rows == 1 && got.consumed == 2);
  st_policy_free(p);
  st_policy_free(b);
}

static void partial_byte_reads_are_not_whole_queue_entries(void) {
  const char *s = "IFS= read -r -n 2 xabc\n";
  unsigned n = 19;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 4)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size = sizeof("IFS= read -r -n 2 xabc\n") - 1u;
  st_policy_t *p = shape("scan"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_queue_t queue = {.delimiter = '\n'};
  rule.queue = &queue;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  queue.aligned = true;
  got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_QUEUE_FRAGMENT);
  CHECK(!got.read_rows && got.report.record_bytes == 2);
  st_policy_free(p);
  st_policy_free(b);
}

static void reopened_queue_is_not_another_input_domain(void) {
  const char *s = "IFS= read -r a <data; IFS= read -r b <dataA\n";
  unsigned n = 42;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 2)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size = sizeof("IFS= read -r a <data; IFS= read -r b <dataA\n") - 1u;
  st_policy_t *p = shape("scan"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_queue_t queue = {.delimiter = '\n'};
  rule.queue = &queue;
  feed.path = FIELD((unsigned)(strstr(s, "data") - s), 4);
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  queue.unique_reads = true;
  got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_QUEUE_REREAD);
  CHECK(got.row == 1 && got.report.opens == 2);
  st_policy_free(p);
  st_policy_free(b);
}

static void worker_must_not_consume_the_queue_descriptor(void) {
  const char *s = "while IFS= read -r x; do emit \"$x\" <empty; doneA\nB\n";
  unsigned n = 47;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 4)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size =
      sizeof("while IFS= read -r x; do emit \"$x\" <empty; doneA\nB\n") - 1u;
  st_policy_t *p = shape("scan"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_queue_t queue = {.delimiter = '\n'};
  rule.queue = &queue;
  shell_act_feed_t all[] = {
      feed, {.path = FIELD((unsigned)(strstr(s, "empty") - s), 5)}};
  inputs.feeds = all;
  inputs.count = 2;
  none.count = 1;
  none.records = true;
  none.delimiter = '\n';
  queue.guard_only = true;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  s = "while IFS= read -r x; do emit \"$x\" <&0; doneA\nB\n";
  n = (unsigned)strlen(s) - 4;
  e.bank_size = strlen(s);
  inputs.count = 1;
  all[0].bytes.start = n;
  got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_QUEUE_DRAIN);
  CHECK(got.ordinal == 0 && got.consumed == 2);
  st_policy_free(p);
  st_policy_free(b);
}

static void queue_single_open_accepts_dups_but_not_replacement(void) {
  const char *s = "{ IFS= read -r x; IFS= read -r y <&0; } <dataA\nB\n";
  unsigned n = 45;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 4)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size =
      sizeof("{ IFS= read -r x; IFS= read -r y <&0; } <dataA\nB\n") - 1u;
  st_policy_t *p = shape("scan"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_queue_t queue = {.delimiter = '\n'};
  rule.queue = &queue;
  feed.path = FIELD(n - 4, 4);
  queue.single_open = true;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  s = "IFS= read -r a <data; IFS= read -r b <dataA\nB\n";
  n = (unsigned)strlen(s) - 4;
  e.bank_size = strlen(s);
  feed.path = FIELD(n - 4, 4);
  feed.bytes.start = n;
  got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_QUEUE_REOPEN);
  st_policy_free(p);
  st_policy_free(b);
}

static void read_masks_observe_branch_specific_consumption(void) {
  const char *s = "IFS= read -r x; scan && IFS= read -r yA\nB\n";
  unsigned n = 38;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 4)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size = sizeof("IFS= read -r x; scan && IFS= read -r yA\nB\n") - 1u;
  st_policy_t *p = shape("scan"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_queue_t queue = {.delimiter = '\n'};
  rule.queue = &queue;
  take.count = 0;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (got.read_rows == 3));
  f[0].raw = 7;
  f[0].other = 0;
  f[0].alternative = true;
  sg_act_paths_t paths = sg_act_paths(s, n, &e, &rule);
  CHECK(paths.complete && paths.routes == 2 && paths.may_read == 3 &&
        paths.must_read == 1);
  queue.require_reads = true;
  paths = sg_act_paths(s, n, &e, &rule);
  CHECK(!paths.complete && !paths.may_read && paths.witness.row == 2);
  st_policy_free(p);
  st_policy_free(b);
}

static void equal_text_is_not_read_provenance(void) {
  const char *s = "IFS=: read -r x y; z=$y; emit \"$z\"A:A\n";
  unsigned n = 34;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 4)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size = sizeof("IFS=: read -r x y; z=$y; emit \"$z\"A:A\n") - 1u;
  st_policy_t *p = shape("scan"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_queue_t queue = {.delimiter = '\n'};
  rule.queue = &queue;
  sg_act_delivery_t delivery = {.field = 1};
  f[1].delivery = &delivery;
  delivery.column = 2;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  s = "IFS=: read -r x y; y=A; emit \"$y\"A:A\n";
  n = 33;
  e.bank_size = strlen(s);
  feed.bytes.start = n;
  got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_QUEUE_SOURCE);
  delivery.column = 1;
  s = "IFS=: read -r x y; emit \"$y\"A:A\n";
  n = (unsigned)strlen(s) - 4;
  e.bank_size = strlen(s);
  feed.bytes.start = n;
  CHECK(sg_act_evaluate(s, n, &e, &rule).finding == SG_ACT_QUEUE_COLUMN);
  st_policy_free(p);
  st_policy_free(b);
}

static void assigned_partial_tail_is_not_necessarily_dispatched(void) {
  const char *s =
      "while IFS= read -r x || [[ -n $x ]]; do emit \"$x\"; donea\nb";
  unsigned n = 55;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 3)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size =
      sizeof("while IFS= read -r x || [[ -n $x ]]; do emit \"$x\"; donea\nb") -
      1u;
  st_policy_t *p = shape("scan"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_queue_t queue = {.delimiter = '\n'};
  rule.queue = &queue;
  sg_act_delivery_t delivery = {.field = 1};
  f[1].delivery = &delivery;
  queue.complete = queue.require_reads = true;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  s = "while IFS= read -r x; do emit \"$x\"; donea\nb";
  n = 40;
  e.bank_size = strlen(s);
  feed.bytes.start = n;
  got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_QUEUE_MISSING);
  CHECK(got.read_rows == 3 && got.delivered == 1 && got.row == 2);
  st_policy_free(p);
  st_policy_free(b);
}

static void equal_payloads_may_be_distinct_occurrences(void) {
  const char *s =
      "while IFS= read -r x || [[ -n $x ]]; do emit \"$x\"; doneA\nA\n";
  unsigned n = 55;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 4)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size =
      sizeof(
          "while IFS= read -r x || [[ -n $x ]]; do emit \"$x\"; doneA\nA\n") -
      1u;
  st_policy_t *p = shape("scan"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_queue_t queue = {.delimiter = '\n'};
  rule.queue = &queue;
  sg_act_delivery_t delivery = {.field = 1};
  f[1].delivery = &delivery;
  queue.unique = true;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  s = "IFS= read -r x; emit \"$x\"; emit \"$x\"A\nA\n";
  n = 36;
  e.bank_size = strlen(s);
  feed.bytes.start = n;
  got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_QUEUE_DUPLICATE);
  CHECK(got.row == 1 && got.ordinal == 1);
  st_policy_free(p);
  st_policy_free(b);
}

static void delivery_credit_is_not_shell_success(void) {
  const char *s = "IFS= read -r x; emit \"$x\"A\n";
  unsigned n = 25;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 2)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size = sizeof("IFS= read -r x; emit \"$x\"A\n") - 1u;
  st_policy_t *p = shape("scan"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_queue_t queue = {.delimiter = '\n'};
  rule.queue = &queue;
  sg_act_delivery_t delivery = {.field = 1};
  f[1].delivery = &delivery;
  sg_act_outcomes_t accepted = {{1}};
  delivery.credit = &accepted;
  queue.complete = true;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  s = "IFS= read -r x; ! emit \"$x\"A\n";
  n = 27;
  e.bank_size = strlen(s);
  feed.bytes.start = n;
  f[1].raw = 7;
  got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_QUEUE_MISSING);
  CHECK(!got.delivered && !got.report.status);
  st_policy_free(p);
  st_policy_free(b);
}

static void queue_prefix_order_is_checked_at_each_credit(void) {
  const char *s =
      "IFS= read -r a; IFS= read -r b; emit \"$a\"; emit \"$b\"A\nB\n";
  unsigned n = 52;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 4)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size =
      sizeof("IFS= read -r a; IFS= read -r b; emit \"$a\"; emit \"$b\"A\nB\n") -
      1u;
  st_policy_t *p = shape("scan"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_queue_t queue = {.delimiter = '\n'};
  rule.queue = &queue;
  sg_act_delivery_t delivery = {.field = 1};
  f[1].delivery = &delivery;
  queue.ordered = true;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  s = "IFS= read -r a; IFS= read -r b; emit \"$b\"; emit \"$a\"A\nB\n";
  n = 52;
  e.bank_size = strlen(s);
  feed.bytes.start = n;
  got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_QUEUE_ORDER);
  CHECK(got.row == 1 && got.delivered == 3);
  st_policy_free(p);
  st_policy_free(b);
}

static void delivery_cannot_splice_fields_from_different_reads(void) {
  const char *s = "IFS=: read -r a b; emit \"$a\" \"$b\"A:B\nA:B\n";
  unsigned n = 33;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 8)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size = sizeof("IFS=: read -r a b; emit \"$a\" \"$b\"A:B\nA:B\n") - 1u;
  st_policy_t *p = shape("scan"), *b = shape("emit * *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_queue_t queue = {.delimiter = '\n'};
  rule.queue = &queue;
  sg_act_delivery_t delivery = {.field = 1};
  f[1].delivery = &delivery;
  delivery.peer = 2;
  delivery.column = 1;
  delivery.peer_column = 2;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  s = "IFS=: read -r a b; IFS=: read -r x y; emit \"$a\" \"$y\"A:B\nA:B\n";
  n = 52;
  e.bank_size = strlen(s);
  feed.bytes.start = n;
  got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_QUEUE_PAIR);
  st_policy_free(p);
  st_policy_free(b);
}

static void row_coordinates_survive_nested_argument_slices(void) {
  const char *s = "f(){ shift; set -- \"$@\" tail; y=\"$1\"; emit \"$y\"; }; "
                  "IFS= read -r x; f skip \"$x\"A\n";
  unsigned n = 79;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 2)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size = sizeof("f(){ shift; set -- \"$@\" tail; y=\"$1\"; emit \"$y\"; "
                       "}; IFS= read -r x; f skip \"$x\"A\n") -
                1u;
  st_policy_t *p = shape("scan"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_queue_t queue = {.delimiter = '\n'};
  rule.queue = &queue;
  sg_act_delivery_t delivery = {.field = 1};
  f[1].delivery = &delivery;
  queue.complete = true;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  s = "f(){ set -- A; emit \"$1\"; }; IFS= read -r x; f \"$x\"A\n";
  n = 51;
  e.bank_size = strlen(s);
  feed.bytes.start = n;
  got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_QUEUE_SOURCE);
  st_policy_free(p);
  st_policy_free(b);
}

static void loop_rows_follow_the_frozen_list_not_a_rebound_slot(void) {
  const char *s = "IFS= read -r a; IFS= read -r b; for i in \"$a\" \"$b\"; do "
                  "b=B; emit \"$i\"; doneA\nB\n";
  unsigned n = 75;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 4)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size = sizeof("IFS= read -r a; IFS= read -r b; for i in \"$a\" "
                       "\"$b\"; do b=B; emit \"$i\"; doneA\nB\n") -
                1u;
  st_policy_t *p = shape("scan"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_queue_t queue = {.delimiter = '\n'};
  rule.queue = &queue;
  sg_act_delivery_t delivery = {.field = 1};
  f[1].delivery = &delivery;
  queue.complete = true;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  s = "IFS= read -r a; IFS= read -r b; for i in \"$a\" B; do emit \"$i\"; "
      "doneA\nB\n";
  n = 67;
  e.bank_size = strlen(s);
  feed.bytes.start = n;
  got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_QUEUE_SOURCE);
  st_policy_free(p);
  st_policy_free(b);
}

static void raw_eof_failure_survives_a_successful_recovery_branch(void) {
  const char *s = "IFS= read -r x; emit \"$x\"A\nB";
  unsigned n = 25;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 3)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size = sizeof("IFS= read -r x; emit \"$x\"A\nB") - 1u;
  st_policy_t *p = shape("scan"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_queue_t queue = {.delimiter = '\n'};
  rule.queue = &queue;
  sg_act_delivery_t delivery = {.field = 1};
  f[1].delivery = &delivery;
  delivery.terminated = true;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  s = "while IFS= read -r x || [[ -n $x ]]; do emit \"$x\"; doneA\nB";
  n = 55;
  e.bank_size = strlen(s);
  feed.bytes.start = n;
  got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_QUEUE_PARTIAL);
  CHECK(got.ordinal == 1 && got.report.record_failures == 2);
  st_policy_free(p);
  st_policy_free(b);
}

static void old_alias_loses_freshness_after_a_terminal_probe(void) {
  const char *s = "IFS= read -r x; y=$x; emit \"$y\"A\n";
  unsigned n = 31;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 2)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size = sizeof("IFS= read -r x; y=$x; emit \"$y\"A\n") - 1u;
  st_policy_t *p = shape("scan"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_queue_t queue = {.delimiter = '\n'};
  rule.queue = &queue;
  sg_act_delivery_t delivery = {.field = 1};
  f[1].delivery = &delivery;
  delivery.latest = true;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  s = "IFS= read -r x; y=$x; IFS= read -r x || emit \"$y\"A\n";
  n = 49;
  e.bank_size = strlen(s);
  feed.bytes.start = n;
  got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_QUEUE_STALE);
  st_policy_free(p);
  st_policy_free(b);
}

static void sibling_pass_cannot_use_an_old_guard_value(void) {
  const char *s =
      "f(){ emit \"$1\"; }; while IFS= read -r x; do f \"$x\"; doneA\nB\n";
  unsigned n = 56;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 4)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size = sizeof("f(){ emit \"$1\"; }; while IFS= read -r x; do f "
                       "\"$x\"; doneA\nB\n") -
                1u;
  st_policy_t *p = shape("scan"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_queue_t queue = {.delimiter = '\n'};
  rule.queue = &queue;
  sg_act_delivery_t delivery = {.field = 1};
  f[1].delivery = &delivery;
  delivery.guard_pass = true;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  s = "while IFS= read -r x; do if test \"$x\" = A; then y=$x; fi; emit "
      "\"$y\"; doneA\nB\n";
  n = 73;
  e.bank_size = strlen(s);
  feed.bytes.start = n;
  got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_QUEUE_PASS);
  CHECK(got.ordinal == 1);
  st_policy_free(p);
  st_policy_free(b);
}

static void physical_retry_budget_includes_failed_results(void) {
  const char *s = "IFS= read -r x; emit \"$x\"A\n";
  unsigned n = 25;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 2)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size = sizeof("IFS= read -r x; emit \"$x\"A\n") - 1u;
  st_policy_t *p = shape("scan"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_queue_t queue = {.delimiter = '\n'};
  rule.queue = &queue;
  sg_act_delivery_t delivery = {.field = 1};
  f[1].delivery = &delivery;
  sg_act_outcomes_t credit = {{1}};
  delivery.credit = &credit;
  f[1].raw = 7;
  queue.bound_attempts = true;
  queue.attempts = 1;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  s = "IFS= read -r x; emit \"$x\" || emit \"$x\"A\n";
  n = 38;
  e.bank_size = strlen(s);
  feed.bytes.start = n;
  got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_QUEUE_ATTEMPTS);
  CHECK(!got.delivered && got.row == 1);
  st_policy_free(p);
  st_policy_free(b);
}

static void exhaustive_delivery_masks_exclude_uncredited_routes(void) {
  const char *s =
      "while IFS= read -r x || [[ -n $x ]]; do emit \"$x\"; doneA\nB\n";
  unsigned n = 55;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 4)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size =
      sizeof(
          "while IFS= read -r x || [[ -n $x ]]; do emit \"$x\"; doneA\nB\n") -
      1u;
  st_policy_t *p = shape("scan"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_queue_t queue = {.delimiter = '\n'};
  rule.queue = &queue;
  sg_act_outcomes_t ok = {{1}};
  sg_act_delivery_t delivery = {.field = 1, .credit = &ok};
  f[1].delivery = &delivery;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (got.delivered == 3));
  f[1].alternative = true;
  f[1].other = 3;
  sg_act_paths_t paths = sg_act_paths(s, n, &e, &rule);
  CHECK(paths.complete && paths.routes == 4 && paths.may_deliver == 3 &&
        !paths.must_deliver && paths.must_read == 3);
  st_policy_free(p);
  st_policy_free(b);
}

static void physical_ack_requires_the_whole_prefix_not_a_high_water_mark(void) {
  const char *s = "IFS= read -r a; IFS= read -r b; emit \"$b\"; emit \"$a\"; "
                  "ack \"$b\"A\nB\n";
  unsigned n = 62;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 4)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size = sizeof("IFS= read -r a; IFS= read -r b; emit \"$b\"; emit "
                       "\"$a\"; ack \"$b\"A\nB\n") -
                1u;
  st_policy_t *p = shape("ack *"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_queue_t queue = {.delimiter = '\n'};
  rule.queue = &queue;
  sg_act_delivery_t delivery = {.field = 1};
  f[1].delivery = &delivery;
  sg_act_delivery_t ack = {.field = 1, .action = SG_ACT_ROW_ACK};
  take.count = 0;
  f[0].delivery = &ack;
  sg_act_outcomes_t accepted = {{1}};
  delivery.credit = &accepted;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  s = "IFS= read -r a; IFS= read -r b; emit \"$b\"; ack \"$b\"A\nB\n";
  n = 51;
  e.bank_size = strlen(s);
  feed.bytes.start = n;
  got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_QUEUE_GAP);
  CHECK(got.row == 1 && !got.acknowledged && got.delivered == 2);
  st_policy_free(p);
  st_policy_free(b);
}

static void physical_revision_cannot_rely_on_old_success(void) {
  const char *s = "IFS= read -r a; IFS= read -r b; emit \"$a\"; ack \"$a\"; "
                  "emit \"$a\"; A\nB\n";
  unsigned n = 64;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 4)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size = sizeof("IFS= read -r a; IFS= read -r b; emit \"$a\"; ack "
                       "\"$a\"; emit \"$a\"; A\nB\n") -
                1u;
  st_policy_t *p = shape("ack *"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_queue_t queue = {.delimiter = '\n'};
  rule.queue = &queue;
  sg_act_delivery_t delivery = {.field = 1};
  f[1].delivery = &delivery;
  sg_act_delivery_t ack = {.field = 1, .action = SG_ACT_ROW_ACK};
  take.count = 0;
  f[0].delivery = &ack;
  sg_act_outcomes_t accepted = {{1}};
  delivery.credit = &accepted;
  ack.action = SG_ACT_ROW_REVISE;
  queue.complete = false;
  queue.unique = true;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  s = "IFS= read -r a; IFS= read -r b; emit \"$a\"; emit \"$b\"; ack "
      "\"$a\"A\nB\n";
  n = 62;
  e.bank_size = strlen(s);
  feed.bytes.start = n;
  queue.complete = true;
  f[0].raw = 7;
  got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_QUEUE_MISSING);
  CHECK(got.row == 1 && got.delivered == 2);
  st_policy_free(p);
  st_policy_free(b);
}

static void retired_rows_cannot_be_resubmitted_on_a_failing_retry(void) {
  const char *s = "IFS= read -r a; IFS= read -r b; emit \"$a\"; ack \"$a\"; "
                  "emit \"$b\"; ack \"$b\"A\nB\n";
  unsigned n = 72;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 4)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size = sizeof("IFS= read -r a; IFS= read -r b; emit \"$a\"; ack "
                       "\"$a\"; emit \"$b\"; ack \"$b\"A\nB\n") -
                1u;
  st_policy_t *p = shape("ack *"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_queue_t queue = {.delimiter = '\n'};
  rule.queue = &queue;
  sg_act_delivery_t delivery = {.field = 1};
  f[1].delivery = &delivery;
  sg_act_delivery_t ack = {.field = 1, .action = SG_ACT_ROW_ACK};
  take.count = 0;
  f[0].delivery = &ack;
  sg_act_outcomes_t accepted = {{1}};
  delivery.credit = &accepted;
  queue.retire_once = true;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  s = "IFS= read -r a; IFS= read -r b; emit \"$a\"; ack \"$a\"; emit \"$a\"; "
      "trueA\nB\n";
  n = 68;
  e.bank_size = strlen(s);
  feed.bytes.start = n;
  got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_QUEUE_REPLAY);
  CHECK(got.acknowledged == 1 && got.ordinal == 2);
  f[1].alternative = true;
  f[1].other = 7;
  CHECK(sg_act_paths(s, n, &e, &rule).witness.finding == SG_ACT_QUEUE_REPLAY);
  st_policy_free(p);
  st_policy_free(b);
}

static void failed_acknowledgement_is_a_debt_on_exposed_success(void) {
  const char *s = "IFS= read -r a; IFS= read -r b; emit \"$a\"; emit \"$b\"; "
                  "ack \"$b\"A\nB\n";
  unsigned n = 62;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 4)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size = sizeof("IFS= read -r a; IFS= read -r b; emit \"$a\"; emit "
                       "\"$b\"; ack \"$b\"A\nB\n") -
                1u;
  st_policy_t *p = shape("ack *"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_queue_t queue = {.delimiter = '\n'};
  rule.queue = &queue;
  sg_act_delivery_t delivery = {.field = 1};
  f[1].delivery = &delivery;
  sg_act_delivery_t ack = {.field = 1, .action = SG_ACT_ROW_ACK};
  take.count = 0;
  f[0].delivery = &ack;
  sg_act_outcomes_t accepted = {{1}};
  delivery.credit = &accepted;
  queue.retire_on_success = true;
  f[0].raw = 7;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  s = "IFS= read -r a; IFS= read -r b; emit \"$a\"; emit \"$b\"; ack \"$b\" || "
      "trueA\nB\n";
  n = 70;
  e.bank_size = strlen(s);
  feed.bytes.start = n;
  got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_QUEUE_UNRETIRED);
  CHECK(!got.acknowledged && got.delivered == 3);
  st_policy_free(p);
  st_policy_free(b);
}

static void queue_backpressure_peaks_before_a_late_acknowledgement(void) {
  const char *s =
      "while IFS= read -r x; do emit \"$x\"; ack \"$x\"; doneA\nB\n";
  unsigned n = 50;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 4)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size =
      sizeof("while IFS= read -r x; do emit \"$x\"; ack \"$x\"; doneA\nB\n") -
      1u;
  st_policy_t *p = shape("ack *"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_queue_t queue = {.delimiter = '\n'};
  rule.queue = &queue;
  sg_act_delivery_t delivery = {.field = 1};
  f[1].delivery = &delivery;
  sg_act_delivery_t ack = {.field = 1, .action = SG_ACT_ROW_ACK};
  take.count = 0;
  f[0].delivery = &ack;
  sg_act_outcomes_t accepted = {{1}};
  delivery.credit = &accepted;
  queue.bound_window = true;
  queue.window = 1;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  s = "IFS= read -r a; IFS= read -r b; emit \"$a\"; emit \"$b\"; ack "
      "\"$b\"A\nB\n";
  n = 62;
  e.bank_size = strlen(s);
  feed.bytes.start = n;
  got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_QUEUE_WINDOW);
  CHECK(got.peak_rows == 2 && got.row == 2 && got.acknowledged == 3);
  st_policy_free(p);
  st_policy_free(b);
}

static void queue_reconciliation_is_a_boundary_not_an_exit_check(void) {
  const char *s =
      "IFS= read -r a; IFS= read -r b; emit \"$b\"; emit \"$a\"; sealA\nA\n";
  unsigned n = 58;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 4)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size = sizeof("IFS= read -r a; IFS= read -r b; emit \"$b\"; emit "
                       "\"$a\"; sealA\nA\n") -
                1u;
  st_policy_t *p = shape("seal"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_queue_t queue = {.delimiter = '\n'};
  rule.queue = &queue;
  sg_act_delivery_t delivery = {.field = 1};
  f[1].delivery = &delivery;
  queue.unique = true;
  take.count = 0;
  sg_act_delivery_t seal = {.action = SG_ACT_ROW_SEAL};
  f[0].delivery = &seal;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  s = "IFS= read -r a; IFS= read -r b; emit \"$a\"; seal; emit \"$b\"; "
      "trueA\nA\n";
  n = 64;
  e.bank_size = strlen(s);
  feed.bytes.start = n;
  got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_QUEUE_SEAL);
  CHECK(got.row == 2 && got.delivered == 3);
  st_policy_free(p);
  st_policy_free(b);
}

static void queue_ack_outcome_projection_distinguishes_masked_failures(void) {
  const char *s = "IFS= read -r a; IFS= read -r b; emit \"$a\"; emit \"$b\"; "
                  "ack \"$b\" || trueA\nB\n";
  unsigned n = 70;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 4)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size = sizeof("IFS= read -r a; IFS= read -r b; emit \"$a\"; emit "
                       "\"$b\"; ack \"$b\" || trueA\nB\n") -
                1u;
  st_policy_t *p = shape("ack *"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_queue_t queue = {.delimiter = '\n'};
  rule.queue = &queue;
  sg_act_delivery_t ack = {.action = SG_ACT_ROW_ACK, .field = 1},
                    deliver = {.field = 1};
  take.count = 0;
  f[0].delivery = &ack;
  f[1].delivery = &deliver;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (got.acknowledged == 3));
  f[0].alternative = true;
  f[0].other = 5;
  sg_act_paths_t paths = sg_act_paths(s, n, &e, &rule);
  CHECK(paths.complete && paths.routes == 2 && paths.must_deliver == 3 &&
        paths.may_ack == 3 && !paths.must_ack);
  st_policy_free(p);
  st_policy_free(b);
}

static void a_late_dispatch_cannot_repair_the_previous_read_boundary(void) {
  const char *s =
      "while IFS= read -r x || [[ -n $x ]]; do emit \"$x\"; doneA\nB\n";
  unsigned n = 55;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 4)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size =
      sizeof(
          "while IFS= read -r x || [[ -n $x ]]; do emit \"$x\"; doneA\nB\n") -
      1u;
  st_policy_t *p = shape("scan"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_queue_t queue = {.delimiter = '\n'};
  rule.queue = &queue;
  sg_act_delivery_t delivery = {.field = 1};
  f[1].delivery = &delivery;
  queue.settle_before_read = true;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  s = "IFS= read -r a; IFS= read -r b; emit \"$a\"; emit \"$b\"; trueA\nB\n";
  n = 58;
  e.bank_size = strlen(s);
  feed.bytes.start = n;
  got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_QUEUE_UNSETTLED);
  CHECK(got.row == 1 && got.ordinal == 0 && got.delivered == 3);
  st_policy_free(p);
  st_policy_free(b);
}

static void format_accepts_actual_bytes_only(void) {
  const char *s = "%s:%s%s\\n";
  shell_source_span_t fields[] = {FIELD(0, 5), FIELD(5, 2), FIELD(7, 2)};
  shell_act_bytes_t b = {.length = 42};
  CHECK(shell_act_format(s, strlen(s), (shell_act_args_t){fields, 3}, &b) ==
        SHELL_DEP_OK);
  CHECK(b.length == 5 && !memcmp(b.bytes, "%s:\\n", 5) && (true));
  fields[1].length = 99;
  CHECK(shell_act_format(s, strlen(s), (shell_act_args_t){fields, 3}, &b) ==
            SHELL_DEP_EUNMODELED &&
        b.length == 5);
}

static void reuse_distinguishes_empty_from_missing(void) {
  const char *s = "%s:%s;ab";
  shell_source_span_t fields[] = {FIELD(0, 6), FIELD(6, 1), FIELD(7, 0),
                                  FIELD(7, 1)};
  shell_act_bytes_t b = {.length = 42};
  CHECK(shell_act_format(s, strlen(s), (shell_act_args_t){fields, 4}, &b) ==
        SHELL_DEP_OK);
  CHECK(b.length == 6 && !memcmp(b.bytes, "a:;b:;", 6) &&
        (b.cycles == 2 && b.consumed == 3 && b.missing == 1));
  {
    const char *s = "xyza";
    shell_source_span_t fields[] = {FIELD(0, 3), FIELD(3, 1)};
    shell_act_bytes_t b = {.length = 42};
    CHECK(shell_act_format(s, strlen(s), (shell_act_args_t){fields, 2}, &b) ==
          SHELL_DEP_OK);
    CHECK(b.length == 3 && !memcmp(b.bytes, "xyz", 3) && (!b.consumed));
  }
}

static void format_escaping_is_not_a_field(void) {
  const char *s = "%%\\t%s\\n12";
  shell_source_span_t fields[] = {FIELD(0, 8), FIELD(8, 1), FIELD(9, 1)};
  shell_act_bytes_t b = {.length = 42};
  CHECK(shell_act_format(s, strlen(s), (shell_act_args_t){fields, 3}, &b) ==
        SHELL_DEP_OK);
  CHECK(b.length == 8 && !memcmp(b.bytes, "%\t1\n%\t2\n", 8) && (true));
}

static void format_bytes_keep_nul_boundaries(void) {
  const char *s = "\\101\\0\\x42F";
  shell_source_span_t fields[] = {FIELD(0, 11)};
  shell_act_bytes_t b = {.length = 42};
  CHECK(shell_act_format(s, strlen(s), (shell_act_args_t){fields, 1}, &b) ==
        SHELL_DEP_OK);
  CHECK(b.length == 4 && !memcmp(b.bytes, "A\000BF", 4) && (true));
  {
    const char *s = "\\x";
    shell_source_span_t fields[] = {FIELD(0, 2)};
    shell_act_bytes_t b = {.length = 42};
    CHECK(shell_act_format(s, strlen(s), (shell_act_args_t){fields, 1}, &b) ==
          SHELL_DEP_EUNMODELED);
    CHECK(b.length == 42 && (true));
  }
}

static void binary_operands_do_not_reparse_percent(void) {
  const char *s = "%b;\\0101%s\\0\\n";
  shell_source_span_t fields[] = {FIELD(0, 3), FIELD(3, 7), FIELD(10, 4)};
  shell_act_bytes_t b = {.length = 42};
  CHECK(shell_act_format(s, strlen(s), (shell_act_args_t){fields, 3}, &b) ==
        SHELL_DEP_OK);
  CHECK(b.length == 7 && !memcmp(b.bytes, "A%s;\000\n;", 7) && (true));
}

static void cancellation_drops_the_format_suffix(void) {
  const char *s = "[%b]\\nab\\cXc";
  shell_source_span_t fields[] = {FIELD(0, 6), FIELD(6, 1), FIELD(7, 4),
                                  FIELD(11, 1)};
  shell_act_bytes_t b = {.length = 42};
  CHECK(shell_act_format(s, strlen(s), (shell_act_args_t){fields, 4}, &b) ==
        SHELL_DEP_OK);
  CHECK(b.length == 6 && !memcmp(b.bytes, "[a]\n[b", 6) &&
        (b.cancelled && b.consumed == 2));
}

static void byte_conversions_preserve_explicit_empties(void) {
  const char *s = "%c%c%calpha";
  shell_source_span_t fields[] = {FIELD(0, 6), FIELD(6, 5), FIELD(11, 0)};
  shell_act_bytes_t b = {.length = 42};
  CHECK(shell_act_format(s, strlen(s), (shell_act_args_t){fields, 3}, &b) ==
        SHELL_DEP_OK);
  CHECK(b.length == 3 && !memcmp(b.bytes, "a\000\000", 3) && (b.missing == 1));
}

static void byte_precision_does_not_count_delimiters(void) {
  const char *s = "%.2s%5aa";
  shell_source_span_t fields[] = {FIELD(0, 6), FIELD(6, 2)};
  shell_act_bytes_t b = {.length = 42};
  CHECK(shell_act_format(s, strlen(s), (shell_act_args_t){fields, 2}, &b) ==
        SHELL_DEP_EUNMODELED);
  CHECK(b.length == 42 && (true));
  {
    const char *s = "%.2s:%.sab\naa";
    shell_source_span_t fields[] = {FIELD(0, 8), FIELD(8, 3), FIELD(11, 2)};
    shell_act_bytes_t b = {.length = 42};
    CHECK(shell_act_format(s, strlen(s), (shell_act_args_t){fields, 3}, &b) ==
          SHELL_DEP_OK);
    CHECK(b.length == 3 && !memcmp(b.bytes, "ab:", 3) && (true));
  }
}

static void field_width_handles_implicit_values(void) {
  const char *s = "%4.2s|%-3s|%2sabcx";
  shell_source_span_t fields[] = {FIELD(0, 14), FIELD(14, 3), FIELD(17, 1)};
  shell_act_bytes_t b = {.length = 42};
  CHECK(shell_act_format(s, strlen(s), (shell_act_args_t){fields, 3}, &b) ==
        SHELL_DEP_OK);
  CHECK(b.length == 11 && !memcmp(b.bytes, "  ab|x  |  ", 11) &&
        (b.missing == 1));
  {
    const char *s = "%4097s";
    shell_source_span_t fields[] = {FIELD(0, 6)};
    shell_act_bytes_t b = {.length = 42};
    CHECK(shell_act_format(s, strlen(s), (shell_act_args_t){fields, 1}, &b) ==
          SHELL_DEP_ETRUNC);
    CHECK(b.length == 42 && (true));
  }
}

static void star_fields_are_consumed_each_pass(void) {
  const char *s = "%*.*s32abcd21b";
  shell_source_span_t fields[] = {FIELD(0, 5), FIELD(5, 1),  FIELD(6, 1),
                                  FIELD(7, 4), FIELD(11, 1), FIELD(12, 1),
                                  FIELD(13, 1)};
  shell_act_bytes_t b = {.length = 42};
  CHECK(shell_act_format(s, strlen(s), (shell_act_args_t){fields, 7}, &b) ==
        SHELL_DEP_OK);
  CHECK(b.length == 5 && !memcmp(b.bytes, " ab b", 5) &&
        (b.cycles == 2 && b.consumed == 6));
}

static void signed_conversion_refuses_overflow(void) {
  const char *s = "%d/%i-32+2-0";
  shell_source_span_t fields[] = {FIELD(0, 5), FIELD(5, 3), FIELD(8, 2),
                                  FIELD(10, 2)};
  shell_act_bytes_t b = {.length = 42};
  CHECK(shell_act_format(s, strlen(s), (shell_act_args_t){fields, 4}, &b) ==
        SHELL_DEP_OK);
  CHECK(b.length == 8 && !memcmp(b.bytes, "-32/20/0", 8) && (b.missing == 1));
  {
    const char *s = "%d2147483648";
    shell_source_span_t fields[] = {FIELD(0, 2), FIELD(2, 10)};
    shell_act_bytes_t b = {.length = 42};
    CHECK(shell_act_format(s, strlen(s), (shell_act_args_t){fields, 2}, &b) ==
          SHELL_DEP_EUNMODELED);
    CHECK(b.length == 42 && (true));
  }
  {
    const char *s = "%d";
    shell_source_span_t fields[] = {FIELD(0, 2), FIELD(2, 0)};
    shell_act_bytes_t b = {.length = 42};
    CHECK(shell_act_format(s, strlen(s), (shell_act_args_t){fields, 2}, &b) ==
          SHELL_DEP_OK);
    CHECK(b.status == 1 && b.length == 1 && !b.missing);
  }
}

static void numeric_bases_are_not_decimal_text(void) {
  const char *s = "%o:%x:%X:%d0x10077255-011";
  shell_source_span_t fields[] = {FIELD(0, 11), FIELD(11, 4), FIELD(15, 3),
                                  FIELD(18, 3), FIELD(21, 4)};
  shell_act_bytes_t b = {.length = 42};
  CHECK(shell_act_format(s, strlen(s), (shell_act_args_t){fields, 5}, &b) ==
        SHELL_DEP_OK);
  CHECK(b.length == 11 && !memcmp(b.bytes, "20:3f:FF:-9", 11) && (true));
  {
    const char *s = "%d08";
    shell_source_span_t fields[] = {FIELD(0, 2), FIELD(2, 2)};
    shell_act_bytes_t b = {.length = 42};
    CHECK(shell_act_format(s, strlen(s), (shell_act_args_t){fields, 2}, &b) ==
          SHELL_DEP_EUNMODELED);
    CHECK(b.length == 42 && (true));
  }
}

static void negative_stars_keep_unclipped_text(void) {
  const char *s = "%*.*s!-6-1text";
  shell_source_span_t fields[] = {FIELD(0, 6), FIELD(6, 2), FIELD(8, 2),
                                  FIELD(10, 4)};
  shell_act_bytes_t b = {.length = 42};
  CHECK(shell_act_format(s, strlen(s), (shell_act_args_t){fields, 4}, &b) ==
        SHELL_DEP_OK);
  CHECK(b.length == 7 && !memcmp(b.bytes, "text  !", 7) && (true));
}

static void stream_output_is_not_an_external_request(void) {
  const char *s =
      "f(){ printf '%s\\n' \"$@\"; }; false && printf '%q' bad; f a bb";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  shell_act_io_t io = {.print_stream = true,
                       .read_mask = 1,
                       .write_mask = 6,
                       .resolve = io_answer};
  e.io = &io;
  e.extended_loops = true;
  e.scalar_output = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(r.prints == 1 && r.printed_bytes == 5 && !r.requests && !r.status);
  io.print_stream = false;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
}

static void printf_option_end_is_a_real_argument(void) {
  const char *s = "f(){ printf \"$@\"; }; f -- '-%s' ab; printf -";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  shell_act_io_t io = {.print_stream = true,
                       .read_mask = 1,
                       .write_mask = 6,
                       .resolve = io_answer};
  e.io = &io;
  e.extended_loops = true;
  e.scalar_output = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(r.printed_bytes == 4 && r.prints == 2);
  s = "f(){ printf \"$@\"; }; f -v x aa";
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
}

static void failed_print_setup_selects_recovery(void) {
  const char *s = "printf skipped >bad || printf ok >>log; ! printf hello >&2";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  shell_act_io_t io = {.print_stream = true,
                       .read_mask = 1,
                       .write_mask = 6,
                       .resolve = io_answer};
  e.io = &io;
  e.extended_loops = true;
  e.scalar_output = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(r.prints == 2 && r.printed_bytes == 7 && r.status == 1 &&
        r.opens == 2 && r.setup_failures == 1);
  s = "printf hidden >&-";
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
}

static void print_actual_sparse_rows_and_defaults(void) {
  const char *s = "A=([1]=one [4]=four); printf '%s\\n' \"${A[@]}\"; printf "
                  "'%s' \"${A[1]}\"; unset -v a; printf '%s' \"${a:-alt}\"";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  shell_act_io_t io = {.print_stream = true,
                       .read_mask = 1,
                       .write_mask = 6,
                       .resolve = io_answer};
  e.io = &io;
  e.extended_loops = true;
  e.scalar_output = true;
  e.indexed_arrays = true;
  e.parameter_choices = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(r.prints == 3 && r.printed_bytes == 15);
}

static void capture_loss_changes_the_transcript(void) {
  const char *s = "printf r; printf 'ow\\n'";
  shell_act_entry_t e = clean;
  shell_act_io_t io = {.print_stream = true,
                       .read_mask = 1,
                       .write_mask = 6,
                       .resolve = io_answer};
  e.io = &io;
  e.scalar_output = true;
  e.extended_loops = true;
  e.brace_groups = true;
  sg_act_transcript_t stream = {.exact = {"row\n", 4}};
  sg_act_rule_t rule = {.stream = &stream};
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && got.emitted == 4);
  s = "v=$(printf 'row\\n'); printf '%s' \"$v\"";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_TRANSCRIPT && got.emitted == 3);
  io.print_stream = false;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_UNKNOWN);
}

static void transcript_follows_open_handles(void) {
  const char *s = "printf hi 3>log >&3; printf nope >other; printf end >>log";
  shell_act_entry_t e = clean;
  shell_act_io_t io = {.print_stream = true,
                       .read_mask = 1,
                       .write_mask = 6,
                       .resolve = io_answer};
  e.io = &io;
  e.scalar_output = true;
  e.extended_loops = true;
  e.brace_groups = true;
  sg_act_transcript_t stream = {.path = {"log", 3}, .exact = {"hiend", 5}};
  sg_act_rule_t rule = {.stream = &stream};
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && got.emitted == 5 &&
        got.report.printed_bytes == 9);
  s = "printf hi 3>log; printf end >>log";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_TRANSCRIPT);
}

static void stream_filters_inherited_channels(void) {
  const char *s = "printf error >&2; printf visible; printf hidden >out";
  shell_act_entry_t e = clean;
  shell_act_io_t io = {.print_stream = true,
                       .read_mask = 1,
                       .write_mask = 6,
                       .resolve = io_answer};
  e.io = &io;
  e.scalar_output = true;
  e.extended_loops = true;
  e.brace_groups = true;
  sg_act_transcript_t stream = {.inherited = 4, .exact = {"error", 5}};
  sg_act_rule_t rule = {.stream = &stream};
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && got.emitted == 5);
  stream.inherited = 2;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_TRANSCRIPT);
}

static void append_requires_the_selected_handle(void) {
  const char *s = "printf x 3>>audit >&3";
  shell_act_entry_t e = clean;
  shell_act_io_t io = {.print_stream = true,
                       .read_mask = 1,
                       .write_mask = 6,
                       .resolve = io_answer};
  e.io = &io;
  e.scalar_output = true;
  e.extended_loops = true;
  e.brace_groups = true;
  sg_act_transcript_t stream = {.path = {"audit", 5}, .append_only = true};
  sg_act_rule_t rule = {.stream = &stream};
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  s = "printf y 3>>audit >audit";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_STREAM_MODE);
}

static void one_open_persists_across_function_calls(void) {
  const char *s = "f(){ printf a; printf b; }; f >>log";
  shell_act_entry_t e = clean;
  shell_act_io_t io = {.print_stream = true,
                       .read_mask = 1,
                       .write_mask = 6,
                       .resolve = io_answer};
  e.io = &io;
  e.scalar_output = true;
  e.extended_loops = true;
  e.brace_groups = true;
  sg_act_transcript_t stream = {.shared_open = true, .exact = {"ab", 2}};
  sg_act_rule_t rule = {.stream = &stream};
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && got.stream_origin > 10);
  s = "printf a >>log; printf b >>log";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_STREAM_REOPEN);
}

static void zero_byte_emissions_are_distinct_events(void) {
  const char *s = "printf '%s' ''; printf x >bad || printf ok";
  shell_act_entry_t e = clean;
  shell_act_io_t io = {.print_stream = true,
                       .read_mask = 1,
                       .write_mask = 6,
                       .resolve = io_answer};
  e.io = &io;
  e.scalar_output = true;
  e.extended_loops = true;
  e.brace_groups = true;
  sg_act_transcript_t stream = {.count_events = true, .events = 2};
  sg_act_rule_t rule = {.stream = &stream};
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && got.emissions == 2 &&
        got.emitted == 2);
  s = "printf ok";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_STREAM_COUNT);
}

static void output_budget_counts_real_passes(void) {
  const char *s = "printf '%s' a b c || printf xy";
  shell_act_entry_t e = clean;
  shell_act_io_t io = {.print_stream = true,
                       .read_mask = 1,
                       .write_mask = 6,
                       .resolve = io_answer};
  e.io = &io;
  e.scalar_output = true;
  e.extended_loops = true;
  e.brace_groups = true;
  sg_act_transcript_t stream = {.limit_bytes = true, .max_bytes = 3};
  sg_act_rule_t rule = {.stream = &stream};
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && got.emitted == 3);
  s = "for i in a b; do printf '%s\\n' \"$i\"; done";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_STREAM_LIMIT && got.emitted == 4);
}

static void raw_line_breaks_split_a_single_audit_event(void) {
  const char *s = "printf '%s\\n' 'a\\nb' >>log";
  shell_act_entry_t e = clean;
  shell_act_io_t io = {.print_stream = true,
                       .read_mask = 1,
                       .write_mask = 6,
                       .resolve = io_answer};
  e.io = &io;
  e.scalar_output = true;
  e.extended_loops = true;
  e.brace_groups = true;
  sg_act_transcript_t stream = {.one_record = true, .delimiter = '\n'};
  sg_act_rule_t rule = {.stream = &stream};
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  s = "printf '%b\\n' 'a\\nb' >>log";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_STREAM_FRAME);
  s = "printf abc";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_STREAM_FRAME);
}

static void transcript_framing_can_cross_calls(void) {
  const char *s = "printf a; printf 'b\\0'";
  shell_act_entry_t e = clean;
  shell_act_io_t io = {.print_stream = true,
                       .read_mask = 1,
                       .write_mask = 6,
                       .resolve = io_answer};
  e.io = &io;
  e.scalar_output = true;
  e.extended_loops = true;
  e.brace_groups = true;
  sg_act_transcript_t stream = {.whole_records = true};
  sg_act_rule_t rule = {.stream = &stream};
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && !got.partial_record);
  s = "printf 'a\\0'; printf tail";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_STREAM_TAIL && got.partial_record);
}

static void repeated_formats_count_records_not_calls(void) {
  const char *s = "printf '%s\\n' one '' three";
  shell_act_entry_t e = clean;
  shell_act_io_t io = {.print_stream = true,
                       .read_mask = 1,
                       .write_mask = 6,
                       .resolve = io_answer};
  e.io = &io;
  e.scalar_output = true;
  e.extended_loops = true;
  e.brace_groups = true;
  sg_act_transcript_t stream = {
      .delimiter = '\n', .count_records = true, .records = 3};
  sg_act_rule_t rule = {.stream = &stream};
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && got.records == 3 &&
        got.emissions == 1);
  stream.records = 1;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_STREAM_ROWS);
}

static void record_width_includes_a_partial_tail(void) {
  const char *s = "printf 'ab'; printf 'cd\\n123'";
  shell_act_entry_t e = clean;
  shell_act_io_t io = {.print_stream = true,
                       .read_mask = 1,
                       .write_mask = 6,
                       .resolve = io_answer};
  e.io = &io;
  e.scalar_output = true;
  e.extended_loops = true;
  e.brace_groups = true;
  sg_act_transcript_t stream = {
      .delimiter = '\n', .bound_record = true, .max_record = 4};
  sg_act_rule_t rule = {.stream = &stream};
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && got.longest_record == 4);
  s = "printf 'aa\\n12345'";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_STREAM_WIDTH && got.longest_record == 5);
}

static void empty_record_between_calls_is_visible(void) {
  const char *s = "printf a; printf '\\n'";
  shell_act_entry_t e = clean;
  shell_act_io_t io = {.print_stream = true,
                       .read_mask = 1,
                       .write_mask = 6,
                       .resolve = io_answer};
  e.io = &io;
  e.scalar_output = true;
  e.extended_loops = true;
  e.brace_groups = true;
  sg_act_transcript_t stream = {.delimiter = '\n', .nonempty = true};
  sg_act_rule_t rule = {.stream = &stream};
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  s = "printf 'a\\n'; printf '\\n'";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_STREAM_EMPTY);
}

static void explicit_empty_is_not_implicit_padding(void) {
  const char *s = "printf '%s:%s' a ''";
  shell_act_entry_t e = clean;
  shell_act_io_t io = {.print_stream = true,
                       .read_mask = 1,
                       .write_mask = 6,
                       .resolve = io_answer};
  e.io = &io;
  e.scalar_output = true;
  e.extended_loops = true;
  e.brace_groups = true;
  sg_act_transcript_t stream = {.exact_arity = true};
  sg_act_rule_t rule = {.stream = &stream};
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  s = "printf '%s:%s' a b c";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_STREAM_ARITY);
  s = "printf literal ignored";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_STREAM_ARITY);
}

static void empty_number_writes_zero_but_fails(void) {
  const char *s = "printf '%d' '' || printf failed";
  shell_act_entry_t e = clean;
  shell_act_io_t io = {.print_stream = true,
                       .read_mask = 1,
                       .write_mask = 6,
                       .resolve = io_answer};
  e.io = &io;
  e.scalar_output = true;
  e.extended_loops = true;
  e.brace_groups = true;
  sg_act_transcript_t stream = {.exact = {"0failed", 7}};
  sg_act_rule_t rule = {.stream = &stream};
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && !got.report.status);
  s = "set -e; printf '%d' ''; printf skipped";
  stream.exact.length = 1;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.report.status == 1 && got.report.aborted &&
        got.status == SG_EFFECT_NO_MATCH);
}

static void transcript_follows_format_origin(void) {
  const char *s = "x='%s'; printf '%s' \"$x\"";
  shell_act_entry_t e = clean;
  shell_act_io_t io = {.print_stream = true,
                       .read_mask = 1,
                       .write_mask = 6,
                       .resolve = io_answer};
  e.io = &io;
  e.scalar_output = true;
  e.extended_loops = true;
  e.brace_groups = true;
  sg_act_transcript_t stream = {.deny_format = 1};
  sg_act_rule_t rule = {.stream = &stream};
  sg_act_mark_t m = {FIELD(3, 2), 1};
  sg_act_data_t data = {.marks = &m, .count = 1};
  rule.data = &data;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  s = "x='%s'; printf \"$x\" data";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_STREAM_FORMAT);
  rule.data = NULL;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_UNKNOWN);
}

static void cancellation_limits_source_demands(void) {
  const char *s = "x=abc; printf '%b' '\\c' \"$x\"";
  shell_act_entry_t e = clean;
  shell_act_io_t io = {.print_stream = true,
                       .read_mask = 1,
                       .write_mask = 6,
                       .resolve = io_answer};
  e.io = &io;
  e.scalar_output = true;
  e.extended_loops = true;
  e.brace_groups = true;
  sg_act_transcript_t stream = {.deny_operand = 1};
  sg_act_rule_t rule = {.stream = &stream};
  sg_act_mark_t m = {FIELD(2, 3), 1};
  sg_act_data_t data = {.marks = &m, .count = 1};
  rule.data = &data;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  s = "x=abc; printf '%.0s' \"$x\"";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_STREAM_OPERAND);
}

static void failed_opens_are_separate_transcripts(void) {
  const char *s = "printf 'ok\\n' >log || printf recovery";
  shell_act_entry_t e = clean;
  shell_act_io_t io = {.print_stream = true,
                       .read_mask = 1,
                       .write_mask = 6,
                       .resolve = io_answer};
  e.io = &io;
  e.scalar_output = true;
  e.extended_loops = true;
  e.brace_groups = true;
  sg_act_transcript_t stream = {.delimiter = '\n'};
  sg_act_rule_t rule = {.stream = &stream};
  io.either = both_open;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_UNKNOWN);
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.routes == 2 && paths.min_records == 0 &&
        paths.max_records == 1 && paths.min_bytes == 3 && paths.max_bytes == 8);
  stream.one_record = true;
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(!paths.complete && paths.witness.finding == SG_ACT_STREAM_FRAME);
}

static void direct_output_needs_an_explicit_declaration(void) {
  const char *s = "printf head; encode val; printf tail";
  shell_act_entry_t e = clean;
  shell_act_io_t io = {.print_stream = true,
                       .read_mask = 1,
                       .write_mask = 6,
                       .resolve = io_answer};
  e.io = &io;
  e.scalar_output = true;
  e.extended_loops = true;
  e.brace_groups = true;
  sg_act_transcript_t stream = {.external = true, .exact = {"headvaltail", 11}};
  sg_act_rule_t rule = {.stream = &stream};
  st_policy_t *p = shape("encode *");
  sg_act_output_t out = {.field = 1};
  sg_act_form_t f = {.shape = p, .output = &out};
  rule.forms = &f;
  rule.count = 1;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && got.emissions == 3);
  f.output = NULL;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_UNKNOWN);
  out = (sg_act_output_t){.bytes = FIELD(100, 2)};
  f.output = &out;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void encoder_terminator_belongs_to_each_actual_call(void) {
  const char *s = "encode a; encode b";
  shell_act_entry_t e = clean;
  shell_act_io_t io = {.print_stream = true,
                       .read_mask = 1,
                       .write_mask = 6,
                       .resolve = io_answer};
  e.io = &io;
  e.scalar_output = true;
  e.extended_loops = true;
  e.brace_groups = true;
  sg_act_transcript_t stream = {
      .external = true, .one_record = true, .exact = {"#a\0#b\0", 6}};
  sg_act_rule_t rule = {.stream = &stream};
  st_policy_t *p = shape("encode *");
  sg_act_output_t out = {.field = 1};
  sg_act_form_t f = {.shape = p, .output = &out};
  rule.forms = &f;
  rule.count = 1;
  sg_act_encoder_t enc = {.prefix = {"#", 1}, .suffix = {"\0", 1}};
  out.encode = &enc;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && got.records == 2);
  enc.suffix.length = 0;
  stream.exact.data = NULL;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_STREAM_FRAME);
  st_policy_free(p);
}

static void escaped_lines_are_one_record_but_raw_lines_are_two(void) {
  const char *s = "encode 'a\nb' >>audit";
  shell_act_entry_t e = clean;
  shell_act_io_t io = {.print_stream = true,
                       .read_mask = 1,
                       .write_mask = 6,
                       .resolve = io_answer};
  e.io = &io;
  e.scalar_output = true;
  e.extended_loops = true;
  e.brace_groups = true;
  sg_act_transcript_t stream = {.external = true,
                                .one_record = true,
                                .delimiter = '\n',
                                .append_only = true,
                                .exact = {"a\\nb\n", 5}};
  sg_act_rule_t rule = {.stream = &stream};
  st_policy_t *p = shape("encode *");
  sg_act_output_t out = {.field = 1};
  sg_act_form_t f = {.shape = p, .output = &out};
  rule.forms = &f;
  rule.count = 1;
  sg_effect_operand_bytes_t map[256] = {['\n'] = {"\\n", 2}, ['n'] = {"X", 1}};
  sg_act_encoder_t enc = {.map = map, .suffix = {"\n", 1}};
  out.encode = &enc;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && got.records == 1);
  enc.map = NULL;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_STREAM_FRAME && got.records == 2);
  st_policy_free(p);
}

static void column_join_preserves_explicit_empties(void) {
  const char *s = "encode a '' c";
  shell_act_entry_t e = clean;
  shell_act_io_t io = {.print_stream = true,
                       .read_mask = 1,
                       .write_mask = 6,
                       .resolve = io_answer};
  e.io = &io;
  e.scalar_output = true;
  e.extended_loops = true;
  e.brace_groups = true;
  sg_act_transcript_t stream = {.external = true, .exact = {"a::c\n", 5}};
  sg_act_rule_t rule = {.stream = &stream};
  st_policy_t *p = shape("encode * * *");
  sg_act_output_t out = {.field = 1};
  sg_act_form_t f = {.shape = p, .output = &out};
  rule.forms = &f;
  rule.count = 1;
  sg_act_encoder_t enc = {
      .columns = 3, .separator = {":", 1}, .suffix = {"\n", 1}};
  out.encode = &enc;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  enc.columns = 4;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void encoder_groups_need_complete_tuples(void) {
  const char *s = "encode a 1 b 2";
  shell_act_entry_t e = clean;
  shell_act_io_t io = {.print_stream = true,
                       .read_mask = 1,
                       .write_mask = 6,
                       .resolve = io_answer};
  e.io = &io;
  e.scalar_output = true;
  e.extended_loops = true;
  e.brace_groups = true;
  sg_act_transcript_t stream = {.external = true, .exact = {"a=1\nb=2\n", 8}};
  sg_act_rule_t rule = {.stream = &stream};
  st_policy_t *p = shape("encode * * * *");
  sg_act_output_t out = {.field = 1};
  sg_act_form_t f = {.shape = p, .output = &out};
  rule.forms = &f;
  rule.count = 1;
  sg_act_encoder_t enc = {
      .columns = 2, .repeat = true, .separator = {"=", 1}, .suffix = {"\n", 1}};
  out.encode = &enc;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && got.emitted == 8);
  enc.columns = 3;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void separator_in_an_operand_creates_an_extra_column(void) {
  const char *s = "printf k; printf '=%s\\n' data";
  shell_act_entry_t e = clean;
  shell_act_io_t io = {.print_stream = true,
                       .read_mask = 1,
                       .write_mask = 6,
                       .resolve = io_answer};
  e.io = &io;
  e.scalar_output = true;
  e.extended_loops = true;
  e.brace_groups = true;
  sg_act_transcript_t stream = {
      .columns = 2, .separator = '=', .delimiter = '\n'};
  sg_act_rule_t rule = {.stream = &stream};
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  s = "printf 'k=%s\\n' 'a=b'";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_STREAM_COLUMNS);
  s = "printf 'x='";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_STREAM_TAIL);
  stream.separator = '\n';
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_UNKNOWN);
}

static void empty_required_column_survives_exact_arity(void) {
  const char *s = "printf '%s=%s\\n' a 1 b 2";
  shell_act_entry_t e = clean;
  shell_act_io_t io = {.print_stream = true,
                       .read_mask = 1,
                       .write_mask = 6,
                       .resolve = io_answer};
  e.io = &io;
  e.scalar_output = true;
  e.extended_loops = true;
  e.brace_groups = true;
  sg_act_transcript_t stream = {.exact_arity = true,
                                .columns = 2,
                                .separator = '=',
                                .delimiter = '\n',
                                .required_columns = 2};
  sg_act_rule_t rule = {.stream = &stream};
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  s = "printf '%s=%s\\n' a 1 b ''";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_STREAM_BLANK);
  stream.required_columns = 4;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_UNKNOWN);
}

static void balanced_global_counts_cannot_hide_a_split_cycle(void) {
  const char *s = "printf '%s' 'a\n' 'b\n'";
  shell_act_entry_t e = clean;
  shell_act_io_t io = {.print_stream = true,
                       .read_mask = 1,
                       .write_mask = 6,
                       .resolve = io_answer};
  e.io = &io;
  e.scalar_output = true;
  e.extended_loops = true;
  e.brace_groups = true;
  sg_act_transcript_t stream = {.delimiter = '\n',
                                .count_records = true,
                                .records = 2,
                                .frame_cycles = true};
  sg_act_rule_t rule = {.stream = &stream};
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  s = "printf '%s' 'a\n\n' b";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_STREAM_CYCLE && got.records == 2);
}

static void queue_credit_needs_the_actual_output_channel(void) {
  const char *s = "while IFS= read -r job; do emit \"$job\" >>log; donea\na\n";
  unsigned n = 50;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 4)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size =
      sizeof("while IFS= read -r job; do emit \"$job\" >>log; donea\na\n") - 1u;
  st_policy_t *p = shape("ack *"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_queue_t queue = {.delimiter = '\n'};
  rule.queue = &queue;
  sg_act_delivery_t delivery = {.field = 1};
  f[1].delivery = &delivery;
  io.print_stream = true;
  sg_act_encoder_t enc = {.suffix = {"\n", 1}};
  sg_act_output_t out = {.field = 1, .encode = &enc}, quiet = {0};
  f[1].output = &out;
  f[0].output = &quiet;
  take.count = 0;
  sg_act_transcript_t stream = {
      .external = true, .path = {"log", 3}, .delimiter = '\n'};
  rule.stream = &stream;
  delivery.logged = true;
  queue.complete = true;
  queue.unique = true;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  s = "while IFS= read -r job; do emit \"$job\" >>wrong; donea\na\n";
  n = 52;
  e.bank_size = strlen(s);
  feed.bytes.start = n;
  got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_QUEUE_LOG);
  st_policy_free(p);
  st_policy_free(b);
}

static void queue_verbatim_detects_ifs_loss(void) {
  const char *s =
      "while IFS= read -r job; do emit \"$job\" >>log; done a \nb\n";
  unsigned n = 50;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 6)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size =
      sizeof("while IFS= read -r job; do emit \"$job\" >>log; done a \nb\n") -
      1u;
  st_policy_t *p = shape("ack *"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_queue_t queue = {.delimiter = '\n'};
  rule.queue = &queue;
  sg_act_delivery_t delivery = {.field = 1};
  f[1].delivery = &delivery;
  io.print_stream = true;
  sg_act_encoder_t enc = {.suffix = {"\n", 1}};
  sg_act_output_t out = {.field = 1, .encode = &enc}, quiet = {0};
  f[1].output = &out;
  f[0].output = &quiet;
  take.count = 0;
  sg_act_transcript_t stream = {
      .external = true, .path = {"log", 3}, .delimiter = '\n'};
  rule.stream = &stream;
  inputs.known_ifs = true;
  inputs.ifs = (shell_record_bytes_t){" ", 1};
  delivery.logged = delivery.verbatim = true;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  s = "while read -r job; do emit \"$job\" >>log; done a \nb\n";
  n = 45;
  e.bank_size = strlen(s);
  feed.bytes.start = n;
  got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_QUEUE_BYTES);
  CHECK(got.row == 1);
  st_policy_free(p);
  st_policy_free(b);
}

static void successful_journal_cannot_contain_uncredited_bytes(void) {
  const char *s = "while IFS= read -r job; do emit \"$job\" >>log; donea\nb\n";
  unsigned n = 50;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 4)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size =
      sizeof("while IFS= read -r job; do emit \"$job\" >>log; donea\nb\n") - 1u;
  st_policy_t *p = shape("ack *"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_queue_t queue = {.delimiter = '\n'};
  rule.queue = &queue;
  sg_act_delivery_t delivery = {.field = 1};
  f[1].delivery = &delivery;
  io.print_stream = true;
  sg_act_encoder_t enc = {.suffix = {"\n", 1}};
  sg_act_output_t out = {.field = 1, .encode = &enc}, quiet = {0};
  f[1].output = &out;
  f[0].output = &quiet;
  take.count = 0;
  sg_act_transcript_t stream = {
      .external = true, .path = {"log", 3}, .delimiter = '\n'};
  rule.stream = &stream;
  queue.journal = true;
  queue.complete = true;
  delivery.logged = true;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  s = "while IFS= read -r job; do emit \"$job\" >>log; done; printf extra "
      ">>loga\nb\n";
  n = 70;
  e.bank_size = strlen(s);
  feed.bytes.start = n;
  got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_QUEUE_JOURNAL);
  CHECK(got.delivered == 3);
  st_policy_free(p);
  st_policy_free(b);
}

static void ack_cannot_borrow_a_later_repaired_transcript(void) {
  const char *s =
      "while IFS= read -r x; do emit \"$x\" >>log; ack \"$x\"; donea\nb\n";
  unsigned n = 56;
  shell_act_entry_t e = clean;
  shell_act_feed_t feed = {.bytes = FIELD(n, 4)};
  shell_act_inputs_t inputs = {.feeds = &feed, .count = 1};
  shell_act_io_t io = {
      .resolve = io_answer, .read_mask = 1, .write_mask = 6, .inputs = &inputs};
  e.io = &io;
  e.extended_loops = true;
  e.brace_groups = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  e.bank_size = sizeof("while IFS= read -r x; do emit \"$x\" >>log; ack "
                       "\"$x\"; donea\nb\n") -
                1u;
  st_policy_t *p = shape("ack *"), *b = shape("emit *");
  sg_act_consume_t take = {.count = 1}, none = {0};
  sg_act_form_t f[] = {{.shape = p, .consume = &take},
                       {.shape = b, .consume = &none}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_queue_t queue = {.delimiter = '\n'};
  rule.queue = &queue;
  sg_act_delivery_t delivery = {.field = 1};
  f[1].delivery = &delivery;
  io.print_stream = true;
  sg_act_encoder_t enc = {.suffix = {"\n", 1}};
  sg_act_output_t out = {.field = 1, .encode = &enc}, quiet = {0};
  f[1].output = &out;
  f[0].output = &quiet;
  take.count = 0;
  sg_act_transcript_t stream = {
      .external = true, .path = {"log", 3}, .delimiter = '\n'};
  rule.stream = &stream;
  queue.journal_ack = true;
  queue.journal = true;
  sg_act_delivery_t ack = {.action = SG_ACT_ROW_ACK, .field = 1};
  f[0].delivery = &ack;
  sg_act_result_t got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  s = "while IFS= read -r x; do emit \"$x\"; ack \"$x\"; printf '%s\\n' \"$x\" "
      ">>log; donea\nb\n";
  n = 76;
  e.bank_size = strlen(s);
  feed.bytes.start = n;
  got = sg_act_evaluate(s, n, &e, &rule);
  CHECK(got.finding == SG_ACT_QUEUE_PREFIX);
  CHECK(got.row == 1 && got.emitted == 4);
  st_policy_free(p);
  st_policy_free(b);
}

static void conditional_selects_one_exact_scalar(void) {
  const char *s = "eligible=yes; if [[ $eligible == yes ]]; then award; fi; "
                  "eligible='a b'; [[ $eligible != a ]]";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.conditions = true;
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 1 && !r.status);
  e.conditions = false;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
}

static void quoted_star_and_dynamic_rhs_are_literals(void) {
  const char *s = "x='*'; y='a b'; [[ $y == \"$x\" ]] && wrong; [[ $x == '*' "
                  "]] && [[ \"$y\" == 'a b' ]]";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.conditions = true;
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(!r.status && !seen.count);
  s = "x=a; y='*'; [[ $x == $y ]]";
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
}

static void unset_expands_empty_not_unknown(void) {
  const char *s =
      "unset -v z; x=; [[ -z $z ]] && [[ -z \"$x\" ]] && [[ $x ]] || ok";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.conditions = true;
  e.extended_loops = true;
  e.parameter_choices = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 1 && !r.status);
  s = "[[ -z $absent ]]";
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
}

static void presence_observes_shadow_and_restoration(void) {
  const char *s = "f(){ local x; [[ -v x ]] && wrong; x=; [[ -v x ]] && "
                  "local_ok; }; x=outer; f; [[ $x == outer ]]";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.conditions = true;
  e.extended_loops = true;
  e.scalar_output = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(!r.status && seen.count == 1);
}

static void patterns_compare_values_not_source_spellings(void) {
  const char *s =
      "x='ab cd'; [[ $x == a*d ]] && [[ $x != a?d ]] && [[ $x == [ab]b* ]]";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.conditions = true;
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(!r.status);
}

static void conditional_status_reads_the_prior_command(void) {
  const char *s =
      "false; [[ $? == 1 ]] && yes; true; [[ \"$?\" != 0 ]] && wrong";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(r.status == 1 && seen.count == 1);
}

static void saved_status_survives_intervening_success(void) {
  const char *s =
      "f(){ false; local rc=$?; true; [[ \"$rc\" == 1 ]]; }; f && publish";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 1 && !r.status);
}

static void shift_changes_conditional_arity_and_values(void) {
  const char *s = "f(){ [[ $# == 2 ]] && shift; [[ $1 == 'a b' ]] && [[ -z "
                  "\"${2}\" ]] && [[ $# == 1 ]]; }; f skip 'a b'";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.conditions = true;
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(!r.status);
}

static void present_empty_is_not_past_end(void) {
  const char *s = "f(){ [[ -v 1 ]] && yes; shift; [[ -v 1 ]] && wrong; }; f ''";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.conditions = true;
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(r.status == 1 && seen.count == 1);
}

static void conditional_numbers_are_not_test_strings(void) {
  const char *s = "f(){ [[ $# -ge 2 ]] && [[ $1 -lt $2 ]]; }; f 9 10 && hit; "
                  "false; [[ $? -eq 1 ]]";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(!r.status && seen.count == 1);
  s = "x=08; [[ $x -eq 8 ]]";
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
}

static void condition_fallback_does_not_read_unused_name(void) {
  const char *s = "x=yes; [[ \"${x:-$unknown}\" == yes ]] && hit; x=; [[ "
                  "\"${x:-no}\" == no ]]";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.conditions = true;
  e.extended_loops = true;
  e.parameter_choices = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(!r.status && seen.count == 1);
}

static void conditional_sparse_values_follow_mutation(void) {
  const char *s =
      "A=([2]=a [9]=b); [[ \"${#A[@]}\" == 2 ]] && hit; [[ \"${A[9]}\" == b ]]";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.conditions = true;
  e.extended_loops = true;
  e.indexed_arrays = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(!r.status && seen.count == 1);
  s = "A=([2]=a); A[2]=z; [[ \"${A[2]}\" == z ]]";
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
            SHELL_DEP_OK &&
        !r.status);
}

static void logical_guards_skip_unreached_unknowns(void) {
  const char *s = "x=yes; [[ $x == yes || $unknown == no ]] && hit; false; [[ "
                  "! ( $x == no && -n $unknown ) && $? == 1 ]]";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(!r.status && seen.count == 1);
  s = "x=no; [[ $x == yes || $unknown == no ]]";
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
}

static void conditional_length_units_follow_locale(void) {
  const char *s =
      "x='éé'; [[ ${#x} -le 3 ]] && hit; LC_ALL=C; [[ ${#x} == 4 ]]";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.conditions = true;
  e.extended_loops = true;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_UTF8;
  e.mutable_locale = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(!r.status && seen.count == 1);
}

static void arithmetic_guard_refuses_mutating_names(void) {
  const char *s = "[[ 2+3 -eq 5 ]] && hit; [[ 010 -eq 8 ]]";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.conditions = true;
  e.extended_loops = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(!r.status && seen.count == 1);
  s = "[[ x++ -eq 0 ]]";
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) !=
        SHELL_DEP_OK);
}

static void conditional_pipeline_members_share_one_fresh_group(void) {
  const char *s =
      "alpha | beta; [[ \"${PIPESTATUS[0]}\" -gt \"${PIPESTATUS[-1]}\" && "
      "\"${#PIPESTATUS[@]}\" == 2 ]] && gamma";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  e.io = &io;
  e.foreground_pipes = true;
  seen.status[0] = 7;
  seen.status[1] = 1;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(!r.status && seen.count == 3);
  s = "alpha | beta; true; [[ \"${PIPESTATUS[0]}\" == 7 ]]";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
}

static void public_activity_ignores_only_declared_private_events(void) {
  const char
      *x = "eligible=yes; if [[ $eligible == yes ]]; then private; fi; tick",
      *y = "tick";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("tick"), *b = shape("private");
  sg_act_public_t pub = {.label = 1}, second = {.label = 2};
  (void)second;
  sg_act_form_t f[] = {{.shape = p, .expose = &pub}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_world_t left = {x, strlen(x), &e, &rule},
                 right = {y, strlen(y), &e, &rule};
  sg_act_view_t view = {0};
  sg_act_difference_t d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_NO_MATCH && d.left == 1 && d.right == 1);
  f[1].expose = &second;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_MATCH);
  rule.count = 1;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
  st_policy_free(b);
}

static void difference_identifies_a_concrete_missing_route(void) {
  const char *x = "private || tick", *y = "private";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("tick"), *b = shape("private");
  sg_act_public_t pub = {.label = 1}, second = {.label = 2};
  (void)second;
  sg_act_form_t f[] = {{.shape = p, .expose = &pub}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_world_t left = {x, strlen(x), &e, &rule},
                 right = {y, strlen(y), &e, &rule};
  sg_act_view_t view = {0};
  f[1].alternative = true;
  f[1].other = 7;
  sg_act_difference_t d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_MATCH && d.side == 1 && d.route == 2 &&
        d.left_unique == 2 && d.right_unique == 1);
  view.budget = 12;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_UNKNOWN && d.analysis == SHELL_DEP_ETRUNC &&
        !d.route);
  st_policy_free(p);
  st_policy_free(b);
}

static void subset_accepts_removed_but_not_new_public_behaviors(void) {
  const char *x = "tick", *y = "private && tick";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("tick"), *b = shape("private");
  sg_act_public_t pub = {.label = 1}, second = {.label = 2};
  (void)second;
  sg_act_form_t f[] = {{.shape = p, .expose = &pub}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_world_t left = {x, strlen(x), &e, &rule},
                 right = {y, strlen(y), &e, &rule};
  sg_act_view_t view = {0};
  view.refinement = true;
  f[1].alternative = true;
  f[1].other = 1;
  sg_act_difference_t d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_NO_MATCH && d.left_unique == 1 &&
        d.right_unique == 2);
  d = sg_act_compare(&right, &left, &view);
  CHECK(d.status == SG_EFFECT_MATCH && d.side == 1);
  st_policy_free(p);
  st_policy_free(b);
}

static void equal_languages_do_not_prove_constant_activity(void) {
  const char *x = "private && tick", *y = "private && tick";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("tick"), *b = shape("private");
  sg_act_public_t pub = {.label = 1}, second = {.label = 2};
  (void)second;
  sg_act_form_t f[] = {{.shape = p, .expose = &pub}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_world_t left = {x, strlen(x), &e, &rule},
                 right = {y, strlen(y), &e, &rule};
  sg_act_view_t view = {0};
  f[1].alternative = true;
  f[1].other = 9;
  sg_act_difference_t d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_NO_MATCH && d.left_unique == 2);
  view.invariant = true;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_MATCH && d.route != d.peer && d.peer);
  st_policy_free(p);
  st_policy_free(b);
}

static void equal_sets_can_have_different_branch_weights(void) {
  const char *x = "private; tick", *y = "tick";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("tick"), *b = shape("private");
  sg_act_public_t pub = {.label = 1}, second = {.label = 2};
  (void)second;
  sg_act_form_t f[] = {{.shape = p, .expose = &pub}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_world_t left = {x, strlen(x), &e, &rule},
                 right = {y, strlen(y), &e, &rule};
  sg_act_view_t view = {0};
  f[1].alternative = true;
  f[1].other = 2;
  sg_act_difference_t d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_NO_MATCH && d.left == 2 && d.right == 1);
  view.multiplicity = true;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_MATCH && d.side == 1);
  st_policy_free(p);
  st_policy_free(b);
}

static void public_fields_keep_empty_and_separated_words(void) {
  const char *x = "tick ab ''", *y = "tick a b";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("tick * *"), *b = shape("private");
  sg_act_public_t pub = {.label = 1}, second = {.label = 2};
  (void)second;
  sg_act_form_t f[] = {{.shape = p, .expose = &pub}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_world_t left = {x, strlen(x), &e, &rule},
                 right = {y, strlen(y), &e, &rule};
  sg_act_view_t view = {0};
  pub.fields = 3;
  sg_act_difference_t d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_MATCH);
  pub.fields = 0;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_NO_MATCH);
  pub.fields = 4;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
  st_policy_free(b);
}

static void projection_follows_actual_function_splices(void) {
  const char *x = "f(){ tick \"$@\"; }; f private a b", *y = "tick other a b";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("tick * * *"), *b = shape("private");
  sg_act_public_t pub = {.label = 1}, second = {.label = 2};
  (void)second;
  sg_act_form_t f[] = {{.shape = p, .expose = &pub}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_world_t left = {x, strlen(x), &e, &rule},
                 right = {y, strlen(y), &e, &rule};
  sg_act_view_t view = {0};
  pub.suffix = 2;
  sg_act_difference_t d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_NO_MATCH);
  pub.suffix = 1;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_MATCH);
  pub.suffix = 5;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
  st_policy_free(b);
}

static void visible_status_is_not_the_final_shell_byte(void) {
  const char *x = "! tick; true", *y = "tick || true";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("tick"), *b = shape("private");
  sg_act_public_t pub = {.label = 1}, second = {.label = 2};
  (void)second;
  sg_act_form_t f[] = {{.shape = p, .expose = &pub}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_world_t left = {x, strlen(x), &e, &rule},
                 right = {y, strlen(y), &e, &rule};
  sg_act_view_t view = {0};
  sg_act_form_t g = f[0];
  g.raw = 7;
  sg_act_rule_t other = {.forms = &g, .count = 1};
  right.rule = &other;
  pub.raw = true;
  sg_act_difference_t d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_MATCH);
  pub.raw = false;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_NO_MATCH);
  st_policy_free(p);
  st_policy_free(b);
}

static void distinct_failures_can_share_a_public_class(void) {
  const char *x = "tick", *y = "tick";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("tick"), *b = shape("private");
  sg_act_public_t pub = {.label = 1}, second = {.label = 2};
  (void)second;
  sg_act_form_t f[] = {{.shape = p, .expose = &pub}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_world_t left = {x, strlen(x), &e, &rule},
                 right = {y, strlen(y), &e, &rule};
  sg_act_view_t view = {0};
  unsigned char classes[256] = {[1] = 1, [2] = 1};
  pub.classes = classes;
  f[0].raw = 1;
  sg_act_form_t g = f[0];
  g.raw = 2;
  sg_act_rule_t other = {.forms = &g, .count = 1};
  right.rule = &other;
  sg_act_difference_t d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_NO_MATCH);
  classes[2] = 2;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_MATCH);
  pub.raw = true;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
  st_policy_free(b);
}

static void launch_projection_distinguishes_empty_from_absent(void) {
  const char *x = "tickX", *y = "tickX";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("tick"), *b = shape("private");
  sg_act_public_t pub = {.label = 1}, second = {.label = 2};
  (void)second;
  sg_act_form_t f[] = {{.shape = p, .expose = &pub}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_world_t left = {x, strlen(x), &e, &rule},
                 right = {y, strlen(y), &e, &rule};
  sg_act_view_t view = {0};
  left.length = right.length = 4;
  shell_act_initial_t var = {.name = FIELD(4, 1), .exported = true},
                      absent = {.name = FIELD(4, 1), .absent = true};
  shell_act_entry_t e2 = e;
  right.entry = &e2;
  e2.initial = &absent;
  e.initial = &var;
  e.initial_count = e2.initial_count = 1;
  e.bank_size = e2.bank_size = 5;
  pub.environment = (sg_effect_operand_bytes_t){"X", 1};
  sg_act_difference_t d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_MATCH);
  e2.initial_count = 0;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
  st_policy_free(b);
}

static void outcome_filter_controls_activity_count(void) {
  const char *x = "tick; true", *y = "true";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("tick"), *b = shape("private");
  sg_act_public_t pub = {.label = 1}, second = {.label = 2};
  (void)second;
  sg_act_form_t f[] = {{.shape = p, .expose = &pub}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_world_t left = {x, strlen(x), &e, &rule},
                 right = {y, strlen(y), &e, &rule};
  sg_act_view_t view = {0};
  sg_act_outcomes_t mask = {{1}};
  pub.visible = &mask;
  f[0].raw = 9;
  sg_act_difference_t d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_NO_MATCH);
  f[0].alternative = true;
  f[0].other = 0;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_MATCH && d.left_unique == 2);
  st_policy_free(p);
  st_policy_free(b);
}

static void public_executable_separates_path_overrides(void) {
  const char *x = "PATH=/a; tick", *y = "PATH=/b; tick";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("tick"), *b = shape("private");
  sg_act_public_t pub = {.label = 1}, second = {.label = 2};
  (void)second;
  sg_act_form_t f[] = {{.shape = p, .expose = &pub}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_world_t left = {x, strlen(x), &e, &rule},
                 right = {y, strlen(y), &e, &rule};
  sg_act_view_t view = {0};
  shell_act_candidate_t table[] = {{"/a/tick", 7, 11}, {"/b/tick", 7, 22}};
  shell_act_search_t search = {
      .candidates = table, .count = 2, .path = "/a", .length = 2};
  e.search = &search;
  pub.executable = true;
  sg_act_difference_t d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_MATCH);
  table[1].identity = 11;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_NO_MATCH);
  search.count = 1;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
  st_policy_free(b);
}

static void channel_projection_ignores_private_setup_history(void) {
  const char *x = "tick 3>>log >&3", *y = "tick >>log";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("tick"), *b = shape("private");
  sg_act_public_t pub = {.label = 1}, second = {.label = 2};
  (void)second;
  sg_act_form_t f[] = {{.shape = p, .expose = &pub}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_world_t left = {x, strlen(x), &e, &rule},
                 right = {y, strlen(y), &e, &rule};
  sg_act_view_t view = {0};
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  e.io = &io;
  pub.descriptors = 2;
  sg_act_difference_t d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_NO_MATCH);
  right.source = "tick >log";
  right.length = strlen(right.source);
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_MATCH);
  e.io = NULL;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
  st_policy_free(b);
}

static void equal_paths_can_have_distinct_offsets(void) {
  const char *x = "tick >out 2>&1", *y = "tick >out 2>out";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("tick"), *b = shape("private");
  sg_act_public_t pub = {.label = 1}, second = {.label = 2};
  (void)second;
  sg_act_form_t f[] = {{.shape = p, .expose = &pub}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_world_t left = {x, strlen(x), &e, &rule},
                 right = {y, strlen(y), &e, &rule};
  sg_act_view_t view = {0};
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  e.io = &io;
  pub.descriptors = 6;
  sg_act_difference_t d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_NO_MATCH);
  pub.aliases = true;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_MATCH);
  right.source = "tick 5>hidden >out 2>&1";
  right.length = strlen(right.source);
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_NO_MATCH);
  st_policy_free(p);
  st_policy_free(b);
}

static void formal_projection_uses_entry_not_remaining_vector(void) {
  const char *x = "f(){ shift; tick; }; f red same",
             *y = "f(){ shift; tick; }; f blue same";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("tick"), *b = shape("private");
  sg_act_public_t pub = {.label = 1}, second = {.label = 2};
  (void)second;
  sg_act_form_t f[] = {{.shape = p, .expose = &pub}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_world_t left = {x, strlen(x), &e, &rule},
                 right = {y, strlen(y), &e, &rule};
  sg_act_view_t view = {0};
  pub.entry_fields = 1;
  sg_act_difference_t d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_MATCH);
  pub.entry_fields = 2;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_NO_MATCH);
  pub.entry_fields = 4;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
  st_policy_free(b);
}

static void public_pass_keys_are_frozen(void) {
  const char *x = "for i in a b; do i=same; tick; done",
             *y = "for i in b a; do i=same; tick; done";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("tick"), *b = shape("private");
  sg_act_public_t pub = {.label = 1}, second = {.label = 2};
  (void)second;
  sg_act_form_t f[] = {{.shape = p, .expose = &pub}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_world_t left = {x, strlen(x), &e, &rule},
                 right = {y, strlen(y), &e, &rule};
  sg_act_view_t view = {0};
  pub.pass_key = true;
  sg_act_difference_t d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_MATCH);
  pub.pass_key = false;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_NO_MATCH);
  st_policy_free(p);
  st_policy_free(b);
}

static void dispatch_projection_survives_subject_rebinding(void) {
  const char *x = "x=a; case $x in a) x=b; tick;; esac",
             *y = "x=b; case $x in b) tick;; esac";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("tick"), *b = shape("private");
  sg_act_public_t pub = {.label = 1}, second = {.label = 2};
  (void)second;
  sg_act_form_t f[] = {{.shape = p, .expose = &pub}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_world_t left = {x, strlen(x), &e, &rule},
                 right = {y, strlen(y), &e, &rule};
  sg_act_view_t view = {0};
  pub.dispatch = true;
  sg_act_difference_t d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_MATCH);
  right.source = "x=a; case $x in a) true ;& b) tick;; esac";
  right.length = strlen(right.source);
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_MATCH);
  pub.dispatch = false;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_NO_MATCH);
  st_policy_free(p);
  st_policy_free(b);
}

static void guarded_call_projection_distinguishes_suppressed_exit(void) {
  const char *x = "set -e; f(){ tick; }; f",
             *y = "set -e; f(){ tick; }; if f; then true; fi";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("tick"), *b = shape("private");
  sg_act_public_t pub = {.label = 1}, second = {.label = 2};
  (void)second;
  sg_act_form_t f[] = {{.shape = p, .expose = &pub}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_world_t left = {x, strlen(x), &e, &rule},
                 right = {y, strlen(y), &e, &rule};
  sg_act_view_t view = {0};
  pub.call_context = true;
  sg_act_difference_t d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_MATCH);
  pub.call_context = false;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_NO_MATCH);
  st_policy_free(p);
  st_policy_free(b);
}

static void equal_status_sets_can_correlate_with_different_events(void) {
  const char *x = "if private; then tick; true; else false; fi",
             *y = "if private; then tick; false; else true; fi";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("tick"), *b = shape("private");
  sg_act_public_t pub = {.label = 1}, second = {.label = 2};
  (void)second;
  sg_act_form_t f[] = {{.shape = p, .expose = &pub}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_world_t left = {x, strlen(x), &e, &rule},
                 right = {y, strlen(y), &e, &rule};
  sg_act_view_t view = {0};
  f[1].alternative = true;
  f[1].other = 1;
  sg_act_difference_t d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_NO_MATCH && d.left_unique == 2);
  view.result = true;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_MATCH);
  st_policy_free(p);
  st_policy_free(b);
}

static void automatic_exit_has_its_own_projection(void) {
  const char *x = "set -e; false; tick", *y = "false";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("tick"), *b = shape("private");
  sg_act_public_t pub = {.label = 1}, second = {.label = 2};
  (void)second;
  sg_act_form_t f[] = {{.shape = p, .expose = &pub}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_world_t left = {x, strlen(x), &e, &rule},
                 right = {y, strlen(y), &e, &rule};
  sg_act_view_t view = {0};
  view.result = true;
  sg_act_difference_t d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_NO_MATCH);
  view.termination = true;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_MATCH);
  right.source = "exit 1";
  right.length = 6;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_MATCH);
  st_policy_free(p);
  st_policy_free(b);
}

static void equal_public_calls_may_have_different_time_bounds(void) {
  const char *x = "private; tick", *y = "tick";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("tick"), *b = shape("private");
  sg_act_public_t pub = {.label = 1}, second = {.label = 2};
  (void)second;
  sg_act_form_t f[] = {{.shape = p, .expose = &pub}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_world_t left = {x, strlen(x), &e, &rule},
                 right = {y, strlen(y), &e, &rule};
  sg_act_view_t view = {0};
  sg_act_window_t window = {.limit = 20};
  sg_act_cost_t small = {.duration = 2}, big = {.duration = 6};
  f[0].cost = &small;
  f[1].cost = &big;
  rule.window = &window;
  view.elapsed = true;
  sg_act_difference_t d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_MATCH);
  small.release = 7;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_NO_MATCH);
  rule.window = NULL;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
  st_policy_free(b);
}

static void matching_trace_sets_do_not_pair_different_inputs(void) {
  const char *x = "private && tick", *y = "private || tick";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("tick"), *b = shape("private");
  sg_act_public_t pub = {.label = 1}, second = {.label = 2};
  (void)second;
  sg_act_form_t f[] = {{.shape = p, .expose = &pub}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_world_t left = {x, strlen(x), &e, &rule},
                 right = {y, strlen(y), &e, &rule};
  sg_act_view_t view = {0};
  uint64_t inputs[] = {0, 1};
  sg_act_service_t service = {.worlds = inputs, .world_count = 2};
  sg_act_change_t probe = {.probe = 1};
  f[1].change = &probe;
  f[1].alternative = true;
  f[1].other = 1;
  rule.service = &service;
  sg_act_difference_t d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_NO_MATCH && d.left_unique == 2);
  view.initial = 1;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_MATCH);
  view.initial = 2;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_NO_MATCH);
  st_policy_free(p);
  st_policy_free(b);
}

static void visible_live_equality_is_not_durable_equality(void) {
  const char *x = "tick", *y = "private";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("tick"), *b = shape("private");
  sg_act_public_t pub = {.label = 1}, second = {.label = 2};
  (void)second;
  sg_act_form_t f[] = {{.shape = p, .expose = &pub}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_world_t left = {x, strlen(x), &e, &rule},
                 right = {y, strlen(y), &e, &rule};
  sg_act_view_t view = {0};
  sg_act_service_t service = {0};
  sg_act_change_t x1 = {.set = 1}, x2 = {.clear = 1};
  f[0].change = &x1;
  f[1].change = &x2;
  rule.service = &service;
  f[0].expose = NULL;
  x2 = (sg_act_change_t){.set = 1, .flush = 1};
  view.live = 1;
  sg_act_difference_t d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_NO_MATCH);
  view.durable = 1;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_MATCH);
  view.durable = 0;
  rule.service = NULL;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
  st_policy_free(b);
}

static void reverted_changes_can_be_publicly_visible(void) {
  const char *x = "tick; private", *y = "private";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("tick"), *b = shape("private");
  sg_act_public_t pub = {.label = 1}, second = {.label = 2};
  (void)second;
  sg_act_form_t f[] = {{.shape = p, .expose = &pub}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_world_t left = {x, strlen(x), &e, &rule},
                 right = {y, strlen(y), &e, &rule};
  sg_act_view_t view = {0};
  sg_act_service_t service = {0};
  sg_act_change_t x1 = {.set = 1}, x2 = {.clear = 1};
  f[0].change = &x1;
  f[1].change = &x2;
  rule.service = &service;
  f[0].expose = NULL;
  view.live = 1;
  sg_act_difference_t d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_NO_MATCH);
  view.transitions = 1;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_MATCH);
  right.source = "tick; tick; private";
  right.length = strlen(right.source);
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_NO_MATCH);
  st_policy_free(p);
  st_policy_free(b);
}

static void open_projection_includes_failed_setup(void) {
  const char *x = "tick <bad >out", *y = "tick >out <bad";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("tick"), *b = shape("private");
  sg_act_public_t pub = {.label = 1}, second = {.label = 2};
  (void)second;
  sg_act_form_t f[] = {{.shape = p, .expose = &pub}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_world_t left = {x, strlen(x), &e, &rule},
                 right = {y, strlen(y), &e, &rule};
  sg_act_view_t view = {0};
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  e.io = &io;
  sg_act_difference_t d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_NO_MATCH);
  view.opens = 2;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_MATCH);
  view.opens = 1;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_NO_MATCH);
  e.io = NULL;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
  st_policy_free(b);
}

static void trace_sees_trimmed_bytes_and_failed_collection(void) {
  const char *x = "printf 'a\\n'; tick",
             *y = "x=$(printf 'a\\n'); printf '%s' \"$x\"; tick";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("tick"), *b = shape("private");
  sg_act_public_t pub = {.label = 1}, second = {.label = 2};
  (void)second;
  sg_act_form_t f[] = {{.shape = p, .expose = &pub}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_world_t left = {x, strlen(x), &e, &rule},
                 right = {y, strlen(y), &e, &rule};
  sg_act_view_t view = {0};
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  e.io = &io;
  io.print_stream = true;
  sg_act_transcript_t stream = {.inherited = 2};
  rule.stream = &stream;
  view.output = true;
  sg_act_difference_t d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_MATCH);
  view.budget = 3;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_UNKNOWN && d.analysis == SHELL_DEP_ETRUNC);
  view.budget = 0;
  rule.stream = NULL;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_UNKNOWN);
  st_policy_free(p);
  st_policy_free(b);
}

static void private_steps_do_not_fragment_the_public_stream(void) {
  const char *x = "printf a; private; printf b; tick", *y = "printf ab; tick";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("tick"), *b = shape("private");
  sg_act_public_t pub = {.label = 1}, second = {.label = 2};
  (void)second;
  sg_act_form_t f[] = {{.shape = p, .expose = &pub}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_world_t left = {x, strlen(x), &e, &rule},
                 right = {y, strlen(y), &e, &rule};
  sg_act_view_t view = {0};
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  e.io = &io;
  io.print_stream = true;
  sg_act_transcript_t stream = {.inherited = 2};
  rule.stream = &stream;
  view.output = true;
  sg_act_difference_t d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_MATCH);
  view.coalesce = true;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_NO_MATCH);
  right.source = "printf a; tick; printf b";
  right.length = strlen(right.source);
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_MATCH);
  st_policy_free(p);
  st_policy_free(b);
}

static void summary_projection_reveals_only_shape(void) {
  const char *x = "printf 'aa\\n'", *y = "printf 'bb\\n'";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("tick"), *b = shape("private");
  sg_act_public_t pub = {.label = 1}, second = {.label = 2};
  (void)second;
  sg_act_form_t f[] = {{.shape = p, .expose = &pub}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_world_t left = {x, strlen(x), &e, &rule},
                 right = {y, strlen(y), &e, &rule};
  sg_act_view_t view = {0};
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  e.io = &io;
  io.print_stream = true;
  sg_act_transcript_t stream = {.inherited = 2};
  rule.stream = &stream;
  view.shape = true;
  stream.delimiter = '\n';
  sg_act_difference_t d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_NO_MATCH);
  right.source = "printf 'b\\nb'";
  right.length = strlen(right.source);
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_MATCH);
  st_policy_free(p);
  st_policy_free(b);
}

static void equal_byte_counts_do_not_hide_extra_probes(void) {
  const char *x = "while IFS= read -r x; do true; donea\nb\n",
             *y = "IFS= read -r x; IFS= read -r xc\nd\n";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("tick"), *b = shape("private");
  sg_act_public_t pub = {.label = 1}, second = {.label = 2};
  (void)second;
  sg_act_form_t f[] = {{.shape = p, .expose = &pub}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_world_t left = {x, strlen(x), &e, &rule},
                 right = {y, strlen(y), &e, &rule};
  sg_act_view_t view = {0};
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  e.io = &io;
  shell_act_feed_t feed = {.bytes = FIELD(0, 4)};
  shell_act_inputs_t input = {.feeds = &feed, .count = 1};
  io.inputs = &input;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  sg_act_queue_t queue = {.delimiter = '\n'};
  rule.queue = &queue;
  shell_act_entry_t e2 = e;
  right.entry = &e2;
  shell_act_feed_t feed2 = feed;
  shell_act_inputs_t input2 = input;
  input2.feeds = &feed2;
  shell_act_io_t io2 = io;
  io2.inputs = &input2;
  e2.io = &io2;
  e.bank_size = left.length;
  e2.bank_size = right.length;
  left.length -= 4;
  right.length -= 4;
  feed.bytes.start = left.length;
  feed2.bytes.start = right.length;
  view.reads = true;
  sg_act_difference_t d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_MATCH);
  view.reads = false;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_NO_MATCH);
  view.reads = true;
  view.budget = 1;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_UNKNOWN && d.analysis == SHELL_DEP_ETRUNC);
  st_policy_free(p);
  st_policy_free(b);
}

static void repeated_content_does_not_hide_the_retired_offset(void) {
  const char *x = "IFS= read -r x; IFS= read -r y; tick \"$x\"a\na\n",
             *y = "IFS= read -r x; IFS= read -r y; tick \"$y\"a\na\n";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("tick *"), *b = shape("private");
  sg_act_public_t pub = {.label = 1}, second = {.label = 2};
  (void)second;
  sg_act_form_t f[] = {{.shape = p, .expose = &pub}, {.shape = b}};
  sg_act_rule_t rule = {.forms = f, .count = 2};
  sg_act_world_t left = {x, strlen(x), &e, &rule},
                 right = {y, strlen(y), &e, &rule};
  sg_act_view_t view = {0};
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  e.io = &io;
  shell_act_feed_t feed = {.bytes = FIELD(0, 4)};
  shell_act_inputs_t input = {.feeds = &feed, .count = 1};
  io.inputs = &input;
  e.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  sg_act_queue_t queue = {.delimiter = '\n'};
  rule.queue = &queue;
  shell_act_entry_t e2 = e;
  right.entry = &e2;
  shell_act_feed_t feed2 = feed;
  shell_act_inputs_t input2 = input;
  input2.feeds = &feed2;
  shell_act_io_t io2 = io;
  io2.inputs = &input2;
  e2.io = &io2;
  e.bank_size = left.length;
  e2.bank_size = right.length;
  left.length -= 4;
  right.length -= 4;
  feed.bytes.start = left.length;
  feed2.bytes.start = right.length;
  pub.fields = 1;
  sg_act_delivery_t delivery = {.field = 1};
  sg_act_consume_t none = {0};
  f[0].delivery = &delivery;
  f[0].consume = &none;
  view.queue_rows = 3;
  sg_act_difference_t d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_MATCH);
  view.queue_rows = 0;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_NO_MATCH);
  view.queue_rows = 4;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_NO_MATCH);
  st_policy_free(p);
  st_policy_free(b);
}

static void keyed_protocol_does_not_borrow_other_resources(void) {
  const char *s = "issue red; issue blue; drop red; use blue";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue *"), *b = shape("use *"), *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && got.resources == 2);
  s = "issue red; use blue";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_PRECONDITION &&
        (got.resource_bits == 1 && got.resource_key.length == 4));
  s = "issue ''; use ''";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_UNKNOWN && (true));
  s = "issue red; use red";
  f[1].resource = NULL;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_UNKNOWN && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void barrier_requires_all_outstanding_keys(void) {
  const char *s = "issue a; issue b; seal";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue *"), *b = shape("seal"), *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  f[1].key = 0;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  s = "issue a; issue b; drop a; seal";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_BARRIER &&
        (got.ordinal == 3 && s[got.resource_key.start] == 'a'));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void commit_partition_uses_raw_byte(void) {
  const char *s = "! issue a; use a";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue *"), *b = shape("use *"), *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  sg_act_outcomes_t ok = {{0, 0, 0, UINT64_C(1) << 63}};
  issue.commits = &ok;
  f[0].raw = 255;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  f[0].raw = 0;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_PRECONDITION && (true));
  f[0].alternative = true;
  f[0].other = 255;
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH && !paths.complete);
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void failed_revision_revokes_prior_approval(void) {
  const char *s = "issue a; drop b || use a";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue *"), *b = shape("use *"), *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  f[2].raw = 7;
  drop.failure_clear = 1;
  drop.failure_set = 2;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  s = "issue a; drop a || use a";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_PRECONDITION && (true));
  use.need = 2;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  drop.failure_clear = 2;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_UNKNOWN && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void pending_cleanup_survives_errexit(void) {
  const char *s = "issue a; use a || drop a";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue *"), *b = shape("use *"), *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  ledger.forbidden = 1;
  f[1].raw = 4;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  s = "set -e; issue a; use a; drop a";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH && got.finding == SG_ACT_RESOURCE_EXIT &&
        (got.report.aborted && got.resource_bits == 1));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void untouched_manifest_keys_still_need_cleanup(void) {
  const char *s = "drop a; drop b";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue *"), *b = shape("use *"), *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  sg_act_seed_t seeds[] = {{FIELD(5, 1), 1}, {FIELD(13, 1), 1}};
  ledger.seeds = seeds;
  ledger.seed_count = 2;
  ledger.forbidden = 1;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && got.resources == 2);
  s = "drop a; true b";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_UNKNOWN && (true));
  s = "drop a; drop c";
  const char *with_bank = "drop a; drop cb";
  e.bank_size = 15;
  seeds[1].key = FIELD(14, 1);
  got = sg_act_evaluate(with_bank, 14, &e, &rule);
  CHECK(got.finding == SG_ACT_RESOURCE_EXIT);
  e.bank_size = 0;
  seeds[1].key = FIELD(0, 1);
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH && got.finding == SG_ACT_RESOURCE_EXIT &&
        (true));
  seeds[1].key = seeds[0].key;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_UNKNOWN && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void closed_manifest_rejects_spurious_work(void) {
  const char *s = "issue a; use a";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue *"), *b = shape("use *"), *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  sg_act_seed_t seed = {.key = FIELD(6, 1)};
  ledger.seeds = &seed;
  ledger.seed_count = 1;
  ledger.closed = true;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  s = "issue a; issue b";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_DOMAIN && (true));
  s = "issue b";
  ledger.seed_count = 0;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_DOMAIN && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void failed_publication_takes_the_rollback_contract(void) {
  const char *s = "issue a; drop a; false";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue *"), *b = shape("use *"), *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  ledger.publish = 1;
  ledger.rollback = 1;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && got.report.status == 1);
  s = "issue a; false";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH && got.finding == SG_ACT_RESOURCE_EXIT &&
        (true));
  s = "issue a; drop a";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH && got.finding == SG_ACT_RESOURCE_EXIT &&
        (true));
  s = "issue a; true";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void rollback_must_restore_prior_set_bits(void) {
  const char *s = "drop a; issue a; false";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue *"), *b = shape("use *"), *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  sg_act_seed_t seed = {.key = FIELD(5, 1), .facts = 1};
  ledger.seeds = &seed;
  ledger.seed_count = 1;
  ledger.restore = 1;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  s = "drop a; issue b; false";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH && got.finding == SG_ACT_RESOURCE_EXIT &&
        (got.resource_bits == 1));
  s = "drop a; issue b; true";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void cleanup_cannot_erase_an_invalid_transition(void) {
  const char *s = "issue a; use a; drop a";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue *"), *b = shape("use *"), *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  sg_act_relation_t rel = {.trigger = 2, .requires_all = 1};
  ledger.relations = &rel;
  ledger.relation_count = 1;
  use.need = 0;
  use.set = 2;
  drop.clear = 3;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  s = "use a; issue a; drop a";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_INVARIANT &&
        (got.ordinal == 0 && got.resource_bits == 1));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void exclusive_branches_never_cross_spend_keys(void) {
  const char *s = "issue a; issue a";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue *"), *b = shape("check"), *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  ledger.limit_distinct = true;
  ledger.distinct = 1;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && got.targeted == 1);
  s = "issue a; drop b";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_DISTINCT && (true));
  s = "if check; then issue a; else issue b; fi";
  f[1].key = 0;
  use.need = 0;
  f[1].alternative = true;
  f[1].other = 8;
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.routes == 2 &&
        paths.status == SG_EFFECT_NO_MATCH);
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void invoice_compares_per_key_multiplicity(void) {
  const char *s = "issue A; issue B; issue A; seal";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue *"), *b = shape("seal"), *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  shell_source_span_t lines[] = {FIELD(6, 1), FIELD(6, 1), FIELD(15, 1)};
  shell_act_args_t invoice = {lines, 3};
  ledger.invoice = &invoice;
  issue.add = 1;
  f[1].key = 0;
  use.need = 0;
  use.reconcile = true;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  s = "issue A; issue B; issue B; seal";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_INVOICE &&
        (got.expected_units == 2 && got.posted_units == 1));
  s = "issue A; issue B; issue A; seal";
  f[0].raw = 7;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_INVOICE && (!got.posted_units));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void invoice_obligations_persist_past_the_last_seal(void) {
  const char *s = "issue A; issue B; issue A; seal";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue *"), *b = shape("seal"), *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  shell_source_span_t lines[] = {FIELD(6, 1), FIELD(6, 1), FIELD(15, 1)};
  shell_act_args_t invoice = {lines, 3};
  ledger.invoice = &invoice;
  issue.add = 1;
  f[1].key = 0;
  use.need = 0;
  use.reconcile = true;
  ledger.settle = true;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  s = "issue A; issue B; issue A; seal; issue A";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_INVOICE && (got.posted_units == 3));
  s = "issue A; issue B";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_INVOICE && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void reversal_never_uses_a_later_credit(void) {
  const char *s = "issue A; issue B; issue A; seal; drop A; issue A; seal";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue *"), *b = shape("seal"), *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  shell_source_span_t lines[] = {FIELD(6, 1), FIELD(6, 1), FIELD(15, 1)};
  shell_act_args_t invoice = {lines, 3};
  ledger.invoice = &invoice;
  issue.add = 1;
  f[1].key = 0;
  use.need = 0;
  use.reconcile = true;
  drop.reverse = 1;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  s = "issue A; issue B; drop A; drop A; issue A; issue A; seal";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_UNDERFLOW && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void quantity_parser_rejects_noncanonical_data(void) {
  const char *s = "issue A 2; issue B 1; seal";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue * *"), *b = shape("seal"), *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  shell_source_span_t lines[] = {FIELD(6, 1), FIELD(6, 1), FIELD(17, 1)};
  shell_act_args_t invoice = {lines, 3};
  ledger.invoice = &invoice;
  issue.add = 1;
  f[1].key = 0;
  use.need = 0;
  use.reconcile = true;
  issue.units = 2;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  s = "issue A 3; issue B 1; seal";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_INVOICE && (true));
  s = "issue A 0; issue B 1; seal";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_UNKNOWN && (true));
  s = "issue A 4294967296; issue B 1; seal";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_UNKNOWN && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void overposting_cannot_be_repaired_later(void) {
  const char *s = "issue A; issue B; issue A; seal";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue *"), *b = shape("seal"), *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  shell_source_span_t lines[] = {FIELD(6, 1), FIELD(6, 1), FIELD(15, 1)};
  shell_act_args_t invoice = {lines, 3};
  ledger.invoice = &invoice;
  issue.add = 1;
  f[1].key = 0;
  use.need = 0;
  use.reconcile = true;
  ledger.no_excess = true;
  drop.reverse = 1;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  s = "issue A; issue B; issue A; seal; issue B; drop B; seal";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_EXCESS &&
        (got.posted_units == 2 && got.expected_units == 1));
  ledger.no_excess = false;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void failed_checkpoint_does_not_certify_an_invoice(void) {
  const char *s = "issue A; issue B; issue A; seal";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue *"), *b = shape("seal"), *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  shell_source_span_t lines[] = {FIELD(6, 1), FIELD(6, 1), FIELD(15, 1)};
  shell_act_args_t invoice = {lines, 3};
  ledger.invoice = &invoice;
  issue.add = 1;
  f[1].key = 0;
  use.need = 0;
  use.reconcile = true;
  ledger.require_seal = true;
  drop.reverse = 1;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  s = "issue A; issue B; issue A; seal; drop A; issue A";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH && got.finding == SG_ACT_RESOURCE_SEAL &&
        (true));
  s = "issue A; issue B; issue A; seal || true";
  f[1].raw = 7;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH && got.finding == SG_ACT_RESOURCE_SEAL &&
        (true));
  s = "issue A; issue B; issue A; seal; drop A; issue A; seal";
  f[1].raw = 0;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void rejected_attempt_still_touches_frozen_ledger(void) {
  const char *s = "issue A; issue B; issue A; seal";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue *"), *b = shape("seal"), *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  shell_source_span_t lines[] = {FIELD(6, 1), FIELD(6, 1), FIELD(15, 1)};
  shell_act_args_t invoice = {lines, 3};
  ledger.invoice = &invoice;
  issue.add = 1;
  f[1].key = 0;
  use.need = 0;
  use.reconcile = true;
  ledger.freeze = true;
  drop.reverse = 1;
  f[2].raw = 7;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  s = "issue A; issue B; issue A; seal; drop A || true";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_FROZEN && (true));
  s = "issue A; issue B; issue A; seal; drop A || true";
  f[1].raw = 2;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void failed_invoice_must_leave_no_partial_charge(void) {
  const char *s = "issue A; issue B; drop B; drop A; false";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue *"), *b = shape("seal"), *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  shell_source_span_t lines[] = {FIELD(6, 1), FIELD(6, 1), FIELD(15, 1)};
  shell_act_args_t invoice = {lines, 3};
  ledger.invoice = &invoice;
  issue.add = 1;
  f[1].key = 0;
  use.need = 0;
  use.reconcile = true;
  ledger.compensate = true;
  drop.reverse = 1;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  s = "issue A; issue B; drop B; false";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_COMPENSATE &&
        (got.report.status == 1 && got.posted_units == 1));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void combined_outstanding_limit_releases_after_reversal(void) {
  const char *s = "issue A; issue B; drop B; issue A";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue *"), *b = shape("seal"), *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  shell_source_span_t lines[] = {FIELD(6, 1), FIELD(6, 1), FIELD(15, 1)};
  shell_act_args_t invoice = {lines, 3};
  ledger.invoice = &invoice;
  issue.add = 1;
  f[1].key = 0;
  use.need = 0;
  use.reconcile = true;
  ledger.limit_outstanding = true;
  ledger.outstanding = 2;
  drop.reverse = 1;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && got.peak_outstanding == 2);
  s = "issue A; issue B; issue A; seal";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_EXPOSURE && (got.peak_outstanding == 3));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void attempt_budget_counts_rejected_attempts_not_just_successes(void) {
  const char *s = "issue a || issue b";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue *"), *b = shape("use *"), *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  ledger.limit_attempts = true;
  ledger.attempts = 1;
  issue.counted = true;
  f[0].raw = 5;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && got.peak_attempts == 1);
  s = "issue a || issue a";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH && got.finding == SG_ACT_RESOURCE_RETRY &&
        (got.peak_attempts == 2));
  f[0].raw = 0;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void token_cannot_migrate_across_keys(void) {
  const char *s = "issue a xx; issue b yy; issue a xx";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue * *"), *b = shape("use * *"),
              *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  issue.counted = true;
  issue.token = 2;
  issue.family = 4;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  s = "issue a xx; issue b xx";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH && got.finding == SG_ACT_RESOURCE_TOKEN &&
        (true));
  s = "issue a ''";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_UNKNOWN && (true));
  s = "issue a xx; use b xx";
  use.need = 0;
  use.counted = true;
  use.token = 2;
  use.family = 5;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void retry_cannot_change_payload_under_one_token(void) {
  const char *s = "issue a xx '' || issue a xx ''";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue * * *"), *b = shape("use *"),
              *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  issue.counted = true;
  issue.token = 2;
  issue.family = 4;
  issue.payload = 3;
  f[0].raw = 7;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  s = "issue a xx red || issue a xx blue";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_PAYLOAD && (true));
  s = "issue a xx red || issue a yy blue";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void stable_token_spends_one_logical_operation(void) {
  const char *s = "issue a xx; issue b yy; issue a xx";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue * *"), *b = shape("use * *"),
              *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  issue.counted = true;
  issue.token = 2;
  issue.family = 4;
  ledger.limit_operations = true;
  ledger.operations = 1;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && got.peak_operations == 1 &&
        got.peak_attempts == 2);
  s = "issue a xx; issue a yy";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_OPERATIONS && (true));
  s = "issue a xx; issue a xx";
  issue.token = 0;
  issue.family = 0;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_OPERATIONS && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void success_closes_only_the_selected_retry_chain(void) {
  const char *s = "issue a xx || use a xx";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue * *"), *b = shape("use * *"),
              *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  issue.counted = true;
  issue.token = 2;
  issue.family = 4;
  use = issue;
  f[0].raw = 3;
  ledger.stop_on_commit = true;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  s = "issue a xx || use a xx; use a xx";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_REPLAY && (true));
  s = "issue a xx || use a xx; use a yy";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void masked_failure_cannot_discharge_a_different_token(void) {
  const char *s = "issue a xx || use a xx";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue * *"), *b = shape("use * *"),
              *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  issue.counted = true;
  issue.token = 2;
  issue.family = 4;
  use = issue;
  f[0].raw = 7;
  ledger.finish_tokens = true;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  s = "issue a xx || use a yy";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_UNRESOLVED &&
        (got.resource_token.start == 8));
  s = "issue a xx || true";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_UNRESOLVED && (true));
  s = "issue a xx";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (got.report.status == 7));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void retry_class_follows_token_not_last_command(void) {
  const char *s = "issue a xx; use b yy; use a xx";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue * *"), *b = shape("use * *"),
              *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  issue.counted = true;
  issue.token = 2;
  issue.family = 4;
  use = issue;
  sg_act_outcomes_t retry = {{1u << 7}};
  use.retry_after = &retry;
  f[0].raw = 7;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  f[0].raw = 8;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_RETRY_STATUS &&
        (got.prior_status == 8 && !got.other_ordinal && got.ordinal == 2));
  s = "issue a xx; use a xx; use a xx";
  f[0].raw = 7;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_RETRY_STATUS &&
        (got.other_ordinal == 1 && !got.prior_status));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void duplicate_receipts_do_not_double_post(void) {
  const char *s = "issue a xx; issue a xx; seal";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue * *"), *b = shape("seal"), *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  issue.counted = true;
  issue.token = 2;
  issue.family = 4;
  issue.once = true;
  issue.add = 1;
  f[1].key = 0;
  use.need = 0;
  use.reconcile = true;
  shell_source_span_t item = FIELD(6, 1);
  shell_act_args_t invoice = {&item, 1};
  ledger.invoice = &invoice;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && got.outstanding == 1 &&
        got.peak_attempts == 2);
  s = "issue a xx; issue a yy; seal";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_INVOICE && (true));
  f[0].raw = 4;
  s = "issue a xx; issue a xx";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (!got.outstanding));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
  {
    const char *s = "issue a xx || use a xx; use a xx";
    shell_act_entry_t e = clean;
    e.conditions = true;
    e.extended_loops = true;
    e.saved_results = true;
    e.case_dispatch = true;
    e.scalar_output = true;
    e.brace_groups = true;
    st_policy_t *p = shape("issue * *"), *b = shape("use * *"),
                *z = shape("drop *");
    sg_act_resource_t issue = {.set = 1}, use = {.need = 1},
                      drop = {.clear = 1};
    sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                         {.shape = b, .key = 1, .resource = &use},
                         {.shape = z, .key = 1, .resource = &drop}};
    sg_act_ledger_t ledger = {0};
    sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
    issue.counted = true;
    issue.token = 2;
    issue.family = 4;
    issue.once = true;
    issue.add = 1;
    use = issue;
    f[0].raw = 7;
    shell_source_span_t item = FIELD(6, 1);
    shell_act_args_t invoice = {&item, 1};
    ledger.invoice = &invoice;
    ledger.settle = true;
    sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
    CHECK(got.status == SG_EFFECT_NO_MATCH && got.outstanding == 1 &&
          got.peak_attempts == 3);
    st_policy_free(p);
    st_policy_free(b);
    st_policy_free(z);
  }
}

static void token_window_closes_on_accepted_retry(void) {
  const char *s = "issue a xx; use a xx; issue b yy";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue * *"), *b = shape("use * *"),
              *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  issue.counted = true;
  issue.token = 2;
  issue.family = 4;
  use = issue;
  f[0].raw = 7;
  ledger.limit_pending = true;
  ledger.pending = 1;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && got.peak_pending_tokens == 1 &&
        got.pending_tokens == 1);
  s = "issue a xx; issue b yy; use a xx; use b yy";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_PENDING &&
        (got.peak_pending_tokens == 2 && !got.pending_tokens));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void equal_version_on_another_artifact_is_not_proof(void) {
  const char *s = "issue a v1; issue b v2; use a v1";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue * *"), *b = shape("use * *"),
              *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  sg_act_revision_t gives = {.field = 2, .issue = true}, takes = {.field = 2};
  issue.revision = &gives;
  use.revision = &takes;
  use.need = 0;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  s = "issue a v1; issue b v2; use a v2";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_VERSION &&
        (got.revision.length == 2 && got.other_ordinal == 0));
  s = "issue a v1; use b v1";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_VERSION && (true));
  s = "issue a v1; use a v1";
  f[0].raw = 7;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_VERSION && (true));
  s = "issue a ''";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_UNKNOWN && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void failed_rewrite_policy_selects_revocation_edge(void) {
  const char *s = "issue a v1; drop b; use a v1";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue * *"), *b = shape("use * *"),
              *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  sg_act_revision_t gives = {.field = 2, .issue = true}, takes = {.field = 2};
  issue.revision = &gives;
  use.revision = &takes;
  use.need = 0;
  drop.revoke = true;
  f[2].raw = 1;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  s = "issue a v1; drop a; use a v1";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_VERSION && (true));
  drop.commit_only = true;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  f[2].raw = 0;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_VERSION && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void failed_delivery_can_retry_before_consuming_proof(void) {
  const char *s = "issue a v1; use a v1; use a v1";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue * *"), *b = shape("use * *"),
              *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  sg_act_revision_t gives = {.field = 2, .issue = true}, takes = {.field = 2};
  issue.revision = &gives;
  use.revision = &takes;
  use.need = 0;
  takes.spend = true;
  takes.success_only = true;
  f[1].raw = 1;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  takes.success_only = false;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_VERSION && (true));
  takes.success_only = true;
  f[1].raw = 0;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_VERSION && (true));
  s = "issue a v1; use a v1; issue a v1; use a v1";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void pending_receipt_cannot_disappear_on_overwrite(void) {
  const char *s = "issue a v1; use a v1; drop a";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue * *"), *b = shape("use * *"),
              *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  sg_act_revision_t gives = {.field = 2, .issue = true}, takes = {.field = 2};
  issue.revision = &gives;
  use.revision = &takes;
  use.need = 0;
  gives.mandatory = true;
  drop.revoke = true;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  s = "issue a v1; issue a v2; use a v2";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_UNUSED && (true));
  s = "issue a v1; drop a";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_UNUSED && (true));
  s = "issue a v1; use a v1";
  f[1].raw = 1;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_UNUSED && (got.revision.length == 2));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void revision_cannot_escape_its_producing_call(void) {
  const char *s = "inner(){ use a r; }; outer(){ issue a r; inner; }; outer";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue * *"), *b = shape("use * *"),
              *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  sg_act_revision_t gives = {.field = 2, .issue = true}, takes = {.field = 2};
  issue.revision = &gives;
  use.revision = &takes;
  use.need = 0;
  gives.local_call = true;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  s = "f(){ issue a r; return 0; }; f; use a r";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_VERSION && (true));
  gives.mandatory = true;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH && got.finding == SG_ACT_RESOURCE_SCOPE &&
        (true));
  s = "issue a r";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_UNKNOWN && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void loop_pass_proofs_do_not_cross_continue(void) {
  const char *s = "for i in a b; do issue a r; use a r; done";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue * *"), *b = shape("use * *"),
              *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  sg_act_revision_t gives = {.field = 2, .issue = true}, takes = {.field = 2};
  issue.revision = &gives;
  use.revision = &takes;
  use.need = 0;
  gives.local_pass = true;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  s = "for i in a b; do if [[ $i == a ]]; then issue a r; continue; fi; use a "
      "r; done";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_VERSION && (true));
  s = "for i in a; do issue a r; break; done";
  gives.mandatory = true;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH && got.finding == SG_ACT_RESOURCE_SCOPE &&
        (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void child_shell_receipts_are_not_parent_local(void) {
  const char *s = "( issue a r; use a r )";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue * *"), *b = shape("use * *"),
              *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  sg_act_revision_t gives = {.field = 2, .issue = true}, takes = {.field = 2};
  issue.revision = &gives;
  use.revision = &takes;
  use.need = 0;
  e.subshells = true;
  takes.same_shell = true;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  s = "( issue a r ); use a r";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH && got.finding == SG_ACT_RESOURCE_SHELL &&
        (true));
  s = "( issue a r ); ( use a r )";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH && got.finding == SG_ACT_RESOURCE_SHELL &&
        (true));
  takes.same_shell = false;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void wrong_guard_cannot_authorize_a_matching_revision(void) {
  const char *s = "if issue a r; then use a r; fi";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue * *"), *b = shape("use * *"),
              *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  sg_act_revision_t gives = {.field = 2, .issue = true}, takes = {.field = 2};
  issue.revision = &gives;
  use.revision = &takes;
  use.need = 0;
  takes.guarded = true;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  s = "issue a r; if true; then use a r; fi";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH && got.finding == SG_ACT_RESOURCE_GUARD &&
        (true));
  s = "issue a r; if issue b r; then use a r; fi";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH && got.finding == SG_ACT_RESOURCE_GUARD &&
        (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void earlier_open_revokes_even_if_the_next_open_fails(void) {
  const char *s = "issue a r; true <bad >a || use a r";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue * *"), *b = shape("use * *"),
              *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  sg_act_revision_t gives = {.field = 2, .issue = true}, takes = {.field = 2};
  issue.revision = &gives;
  use.revision = &takes;
  use.need = 0;
  ledger.revoke_opens = true;
  shell_act_io_t io = {.read_mask = 1, .write_mask = 6, .resolve = io_answer};
  e.io = &io;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  s = "issue a r; true >a <bad || use a r";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_VERSION && (true));
  s = "issue a r; use a r >>a";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_VERSION && (true));
  e.io = NULL;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_UNKNOWN && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void peer_requirement_binds_the_actual_second_operand(void) {
  const char *s = "issue lock; use state lock";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue *"), *b = shape("use * *"),
              *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  sg_act_peer_t partner = {.field = 2, .need = 1};
  use.need = 0;
  use.peer = &partner;
  use.set = 2;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && got.targeted == 2);
  s = "issue lock; use state other";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH && got.finding == SG_ACT_RESOURCE_PEER &&
        (true));
  s = "issue lock; use lock lock";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH && got.finding == SG_ACT_RESOURCE_ALIAS &&
        (true));
  s = "issue lock; use state lock";
  ledger.limit_distinct = true;
  ledger.distinct = 1;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_DISTINCT && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void handoff_releases_only_the_selected_source_on_commit(void) {
  const char *s = "issue a; use b a; use c b";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue *"), *b = shape("use * *"),
              *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  sg_act_peer_t partner = {.field = 2, .need = 1};
  use.need = 0;
  use.peer = &partner;
  use.set = 2;
  partner.clear = 1;
  use.set = 1;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  s = "issue a; use b a; use c a";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH && got.finding == SG_ACT_RESOURCE_PEER &&
        (true));
  f[1].raw = 7;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  s = "issue a; use b a";
  f[1].raw = 0;
  partner.set = 2;
  sg_act_relation_t rel = {.trigger = 2, .requires_all = 1};
  ledger.relations = &rel;
  ledger.relation_count = 1;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_INVARIANT && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void reissuing_the_same_version_breaks_derivation(void) {
  const char *s = "issue src v1; build pkg src v2; use pkg v2";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue * *"), *b = shape("build * * *"),
              *z = shape("use * *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  sg_act_revision_t proof = {.field = 2, .issue = true},
                    derived = {.field = 3, .issue = true}, read = {.field = 2};
  sg_act_peer_t peer = {.field = 2, .derive = true};
  issue.revision = &proof;
  use.revision = &derived;
  use.peer = &peer;
  use.need = 0;
  drop.revision = &read;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  s = "issue src v1; build pkg src v2; issue src v1; use pkg v2";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_ANCESTOR && (true));
  s = "build pkg src v2";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.finding == SG_ACT_RESOURCE_ANCESTOR);
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void multi_stage_derivation_requires_every_live_ancestor(void) {
  const char *s = "issue a v; build b a w; build c b x; use c x";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue * *"), *b = shape("build * * *"),
              *z = shape("use * *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  sg_act_revision_t proof = {.field = 2, .issue = true},
                    derived = {.field = 3, .issue = true}, read = {.field = 2};
  sg_act_peer_t peer = {.field = 2, .derive = true};
  issue.revision = &proof;
  use.revision = &derived;
  use.peer = &peer;
  use.need = 0;
  drop.revision = &read;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  s = "issue a v; build b a w; build c b x; issue a v; use c x";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_ANCESTOR &&
        (s[got.resource_key.start] == 'a'));
  s = "issue a v; build b a w; build a b x";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_ANCESTOR && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void retention_observes_intermediate_ancestor_loss(void) {
  const char *s = "issue a v; build b a w; use b w";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue * *"), *b = shape("build * * *"),
              *z = shape("use * *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  sg_act_revision_t proof = {.field = 2, .issue = true},
                    derived = {.field = 3, .issue = true}, read = {.field = 2};
  sg_act_peer_t peer = {.field = 2, .derive = true};
  issue.revision = &proof;
  use.revision = &derived;
  use.peer = &peer;
  use.need = 0;
  drop.revision = &read;
  ledger.retained = 2;
  use.set = 2;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  s = "issue a v; build b a w; issue a v; build b a w";
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_MATCH &&
        got.finding == SG_ACT_RESOURCE_RETENTION &&
        (got.ordinal == 2 && s[got.resource_key.start] == 'b'));
  s = "issue a v; build b a w; use b w; issue a v";
  drop.clear = 2;
  got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void partial_walks_publish_no_resource_extrema(void) {
  const char *s = "issue a xx && use b yy";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue * *"), *b = shape("use * *"),
              *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  issue.counted = true;
  issue.token = 2;
  issue.family = 4;
  shell_act_args_t invoice = {0};
  ledger.invoice = &invoice;
  issue.add = 2;
  use = issue;
  use.add = 3;
  f[0].alternative = true;
  f[0].other = 7;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_UNKNOWN);
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.min_targeted == 1 && paths.max_targeted == 2 &&
        !paths.min_outstanding && paths.max_outstanding == 5 &&
        paths.max_exposure == 5 && paths.max_pending_tokens == 1);
  ledger.limit_pending = true;
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(!paths.complete && paths.status == SG_EFFECT_MATCH &&
        !paths.max_targeted && !paths.max_exposure);
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void paired_ledger_ignores_hidden_and_reordered_state(void) {
  const char *s = "issue a; issue b; drop c";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue *"), *b = shape("use *"), *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  const char *v = "issue b; issue a";
  sg_act_world_t left = {s, strlen(s), &e, &rule},
                 right = {v, strlen(v), &e, &rule};
  sg_act_view_t view = {.resource_facts = 1};
  sg_act_difference_t d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_NO_MATCH);
  right.source = "issue b; issue c";
  right.length = strlen(right.source);
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_MATCH);
  view.budget = 3;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_UNKNOWN && d.analysis == SHELL_DEP_ETRUNC);
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void paired_postings_distinguish_equal_totals_and_sets(void) {
  const char *s = "issue a; issue b; issue a";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue *"), *b = shape("use *"), *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  shell_act_args_t invoice = {0};
  ledger.invoice = &invoice;
  issue.add = 1;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_NO_MATCH);
  const char *v = "issue a; issue b; issue b";
  sg_act_world_t left = {s, strlen(s), &e, &rule},
                 right = {v, strlen(v), &e, &rule};
  sg_act_view_t view = {.resource_facts = 1};
  sg_act_difference_t d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_NO_MATCH);
  view.posted = true;
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_MATCH);
  right.source = "issue b; issue a; issue a";
  right.length = strlen(right.source);
  d = sg_act_compare(&left, &right, &view);
  CHECK(d.status == SG_EFFECT_NO_MATCH);
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void reused_ledger_does_not_inherit_alternative_receipts(void) {
  const char *s = "issue a xx || issue a xx";
  shell_act_entry_t e = clean;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  e.brace_groups = true;
  st_policy_t *p = shape("issue * *"), *b = shape("use * *"),
              *z = shape("drop *");
  sg_act_resource_t issue = {.set = 1}, use = {.need = 1}, drop = {.clear = 1};
  sg_act_form_t f[] = {{.shape = p, .key = 1, .resource = &issue},
                       {.shape = b, .key = 1, .resource = &use},
                       {.shape = z, .key = 1, .resource = &drop}};
  sg_act_ledger_t ledger = {0};
  sg_act_rule_t rule = {.forms = f, .count = 3, .ledger = &ledger};
  issue.counted = true;
  issue.family = 5;
  issue.token = 2;
  ledger.stop_on_commit = true;
  f[0].alternative = true;
  f[0].other = 7;
  sg_act_result_t got = sg_act_evaluate(s, strlen(s), &e, &rule);
  CHECK(got.status == SG_EFFECT_UNKNOWN);
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.routes == 3 && paths.max_pending_tokens == 1);
  sg_act_view_t view = {.resource_facts = 1};
  sg_act_world_t w = {s, strlen(s), &e, &rule};
  sg_act_difference_t d = sg_act_compare(&w, &w, &view);
  CHECK(d.status == SG_EFFECT_NO_MATCH && d.left_unique == 2);
  rule.ledger = NULL;
  f[0].resource = NULL;
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && !paths.max_targeted);
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void ordered_wait_identifies_only_the_final_supplier(void) {
  const char *s = "alpha & a=$!; beta & b=$!; wait \"$b\" \"$a\"";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.fixed_jobs = true;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  seen.status[0] = 7;
  seen.status[1] = 19;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(r.joins == 1 && r.last_join.retired == 3 && r.last_join.owner == 1 &&
        r.status == 7 && r.last_join.raw == 7);
  s = "alpha & beta & wait";
  seen = (seen_t){.status = {7, 19}};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
            SHELL_DEP_OK &&
        !r.last_join.owner && r.last_join.retired == 3 && !r.status);
}

static void post_wait_view_is_borrowed_only_in_the_joining_shell(void) {
  const char *s =
      "alpha & a=$!; wait \"$a\"; beta; gamma & after; wait; done_now";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.fixed_jobs = true;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 5 && !seen.joined[0] && seen.joined[1] == 1 &&
        !seen.joined[2] && seen.joined[3] == 1 && !seen.joined[4]);
}

static void saved_handle_equality_survives_retirement(void) {
  const char *s = "alpha & a=$!; saved=$a; beta & b=$!; wait \"$a\"; [[ $saved "
                  "== \"$a\" && $a != \"$b\" ]] && hit; wait";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.fixed_jobs = true;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(!r.status && seen.count == 3);
  s = "alpha & a=$!; [[ $a == 123 ]]";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
}

static void saved_handle_has_presence_not_numeric_bytes(void) {
  const char *s =
      "alpha & a=$!; wait; [[ -v a && -n \"$a\" && ! -z $a ]] && hit";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.fixed_jobs = true;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 2 && !r.status);
  s = "alpha & a=$!; emit \"$a\"";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
}

static void next_wait_singleton_and_no_child_are_distinct(void) {
  const char *s = "alpha & wait -n";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.fixed_jobs = true;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.next_jobs = true;
  seen.status[0] = 127;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(r.last_join.next && r.last_join.eligible == 1 &&
        r.last_join.owner == 1 && r.status == 127 && !r.pending);
  s = "wait -n";
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
            SHELL_DEP_OK &&
        r.status == 127 && !r.last_join.owner && !r.last_join.retired);
  s = "alpha & beta & wait -n";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
  e.next_jobs = false;
  s = "alpha & wait -n";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
}

static void next_wait_respects_the_actual_subset(void) {
  const char *s = "alpha & a=$!; c=$a; beta & wait -n -- \"$a\" \"$c\"";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.fixed_jobs = true;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.next_jobs = true;
  seen.status[0] = 5;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(r.last_join.owner == 1 && r.last_join.eligible == 1 && r.pending == 2 &&
        r.status == 5);
  s = "alpha & a=$!; wait \"$a\"; wait -n \"$a\"";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
  s = "alpha & wait -n \"$unknown\"";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
}

static void wait_assignment_is_atomic_after_operand_expansion(void) {
  const char *s = "alpha & a=$!; saved=$a; wait -n -p a \"$a\"; [[ $a == "
                  "\"$saved\" ]] && hit; wait -n -p a || [[ ! -v a ]]";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.fixed_jobs = true;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.next_jobs = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 2 && !r.status && r.joins == 2 &&
        r.last_join.destination.length == 1 && !r.last_join.owner);
  s = "wait -n -p OPTIND";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
  s = "wait -n -p a -p b";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
  s = "wait -n -p";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
}

static void next_choice_preserves_status_and_identity(void) {
  const char *s =
      "render A & a=$!; failjob B & b=$!; wait -n -p p \"$a\" \"$b\"";
  shell_act_entry_t e = job_entry;
  e.next_jobs = true;
  e.saved_results = true;
  e.conditions = true;
  e.extended_loops = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("render *"), *b = shape("inspect *"),
              *z = shape("failjob *");
  sg_act_form_t f[] = {{.shape = p, .key = 1, .role = SG_ACT_JOB},
                       {.shape = b, .key = 1},
                       {.shape = z, .key = 1, .role = SG_ACT_JOB, .raw = 7}};
  sg_act_rule_t rule = {.forms = f, .count = 3};
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.routes == 2 && paths.normal[0] == 129);
  CHECK(sg_act_evaluate(s, strlen(s), &e, &rule).status == SG_EFFECT_UNKNOWN);
  s = "render A & a=$!; failjob B & b=$!; wait -n -p p; if [[ $p == \"$a\" ]]; "
      "then true; else false; fi";
  f[0].alternative = true;
  f[0].other = 3;
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_NO_MATCH && paths.complete &&
        (paths.routes == 4 && paths.normal[0] == 3));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void retirement_sets_preserve_unselected_work(void) {
  const char *s =
      "render A & a=$!; render B & b=$!; render C & wait -n \"$a\" \"$b\"";
  shell_act_entry_t e = job_entry;
  e.next_jobs = true;
  e.saved_results = true;
  e.conditions = true;
  e.extended_loops = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("render *"), *b = shape("inspect *"),
              *z = shape("failjob *");
  sg_act_form_t f[] = {{.shape = p, .key = 1, .role = SG_ACT_JOB},
                       {.shape = b, .key = 1},
                       {.shape = z, .key = 1, .role = SG_ACT_JOB, .raw = 7}};
  sg_act_rule_t rule = {.forms = f, .count = 3};
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.routes == 2 && paths.may_pending == 7 &&
        paths.must_pending == 4);
  s = "render A & a=$!; render B & b=$!; wait -n; wait -n";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_NO_MATCH && paths.complete &&
        (!paths.may_pending && !paths.must_pending && paths.routes == 2));
  s = "render A & a=$!; render B & b=$!; wait -n";
  rule.require_join = true;
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_MISSING_JOIN &&
        (!paths.complete && !paths.may_pending));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void negated_wait_retains_the_failing_child(void) {
  const char *s = "set -e; alpha & ! wait -n -p p && inspect A";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.fixed_jobs = true;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.next_jobs = true;
  seen.status[0] = 7;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(r.last_join.raw == 7 && !r.status && !r.aborted && seen.count == 2 &&
        !r.pending);
  s = "set -e; alpha & ! wait \"$!\"";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
            SHELL_DEP_OK &&
        r.status == 1 && !r.aborted && !r.pending);
}

static void function_local_wait_destination_restores_outer_handle(void) {
  const char *s = "f(){ local p; wait -n -p p \"$a\"; [[ $p == \"$a\" ]]; }; "
                  "p=outer; alpha & a=$!; f && [[ $p == outer ]] && hit";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.fixed_jobs = true;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.next_jobs = true;
  e.scalar_output = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(r.calls == 1 && seen.count == 2 && !r.pending && !r.status);
  s = "f(){ wait -n; }; alpha & f & wait";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_EUNMODELED);
}

static void wait_guard_is_not_a_stale_join_snapshot(void) {
  const char *s =
      "alpha & if wait -n; then ok; else bad; fi; if true; then later; fi";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.fixed_jobs = true;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.next_jobs = true;
  seen.status[0] = 7;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 3 && seen.wait_guard[1] == 1 && !seen.wait_guard[2] &&
        seen.joined[2] == 1);
  s = "alpha & while wait -n; do ok; done";
  seen = (seen_t){0};
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
            SHELL_DEP_OK &&
        seen.wait_guard[1] == 1 && r.joins == 2);
}

static void saved_case_does_not_inherit_the_latest_join(void) {
  const char *s =
      "alpha & a=$!; beta & b=$!; wait \"$a\"; saved=$?; copy=$saved; wait "
      "\"$b\"; case $? in 7) direct;; esac; case $copy in 7) prior;; esac";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.fixed_jobs = true;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.next_jobs = true;
  seen.status[0] = seen.status[1] = 7;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 4 && seen.wait_case[2] == 2 && seen.wait_case[3] == 1 &&
        seen.joined[3] == 2);
}

static void function_return_propagates_only_proved_wait_bytes(void) {
  const char *s =
      "inner(){ wait -n; rc=$?; true; return \"$rc\"; }; outer(){ inner; }; "
      "fake(){ wait -n; return 7; }; alpha & if outer; then ok; else bad; fi; "
      "beta & if fake; then ok; else bad; fi";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.fixed_jobs = true;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.next_jobs = true;
  seen.status[0] = seen.status[2] = 7;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 4 && seen.wait_guard[1] == 1 && !seen.wait_guard[3]);
}

static void loop_result_keeps_last_reached_wait_owner(void) {
  const char *s = "alpha & if for i in a; do wait -n; done; then yes; fi; beta "
                  "& if { wait -n; }; then ok; fi";
  shell_act_entry_t e = clean;
  seen_t seen = {0};
  shell_act_report_t r = {0};
  e.fixed_jobs = true;
  e.conditions = true;
  e.extended_loops = true;
  e.saved_results = true;
  e.case_dispatch = true;
  e.next_jobs = true;
  e.brace_groups = true;
  CHECK(shell_act_analyze(s, strlen(s), &e, observe, &seen, &r) ==
        SHELL_DEP_OK);
  CHECK(seen.count == 4 && seen.wait_guard[1] == 1 && seen.wait_guard[3] == 2);
}

static void next_result_inspects_only_its_completed_worker(void) {
  const char *s =
      "render A & a=$!; render B & b=$!; wait -n -p p \"$a\" \"$b\"; if [[ $p "
      "== \"$a\" ]]; then inspect A; else inspect B; fi";
  shell_act_entry_t e = job_entry;
  e.next_jobs = true;
  e.saved_results = true;
  e.conditions = true;
  e.extended_loops = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("render *"), *b = shape("inspect *"),
              *z = shape("failjob *");
  sg_act_form_t f[] = {{.shape = p, .key = 1, .role = SG_ACT_JOB},
                       {.shape = b, .key = 1},
                       {.shape = z, .key = 1, .role = SG_ACT_JOB, .raw = 7}};
  sg_act_rule_t rule = {.forms = f, .count = 3};
  sg_act_reap_t reap = {0};
  rule.reap = &reap;
  f[1].collect = true;
  reap.next_only = true;
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.routes == 2);
  s = "render A & a=$!; render B & b=$!; wait -n -p p; inspect A";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_REAP_KEY &&
        (paths.witness.joined_worker == 2));
  s = "render A & a=$!; render B & b=$!; inspect A";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_REAP_SOURCE && (true));
  s = "render A & a=$!; render B & b=$!; wait \"$a\"; inspect A";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_REAP_SOURCE && (true));
  reap.next_only = false;
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_NO_MATCH && paths.complete && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void inverted_wait_does_not_authorize_failed_output(void) {
  const char *s =
      "render A & a=$!; failjob B & b=$!; if wait -n -p p; then inspect A; fi";
  shell_act_entry_t e = job_entry;
  e.next_jobs = true;
  e.saved_results = true;
  e.conditions = true;
  e.extended_loops = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("render *"), *b = shape("inspect *"),
              *z = shape("failjob *");
  sg_act_form_t f[] = {{.shape = p, .key = 1, .role = SG_ACT_JOB},
                       {.shape = b, .key = 1},
                       {.shape = z, .key = 1, .role = SG_ACT_JOB, .raw = 7}};
  sg_act_rule_t rule = {.forms = f, .count = 3};
  sg_act_reap_t reap = {0};
  rule.reap = &reap;
  f[1].collect = true;
  sg_act_outcomes_t ok = {{1}};
  reap.accepted = &ok;
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.routes == 2);
  s = "render A & a=$!; failjob B & b=$!; ! wait -n && inspect B";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_REAP_STATUS &&
        (paths.witness.prior_status == 7));
  s = "render A & a=$!; failjob B & b=$!; wait -n -p p \"$a\" \"$b\"; if [[ $p "
      "== \"$a\" ]]; then inspect A; else inspect B; fi";
  ok.bits[0] |= 128;
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_NO_MATCH && paths.complete && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void worker_tail_cannot_hide_a_failed_render(void) {
  const char *s = "f(){ failjob B; true; }; f & wait -n && inspect B";
  shell_act_entry_t e = job_entry;
  e.next_jobs = true;
  e.saved_results = true;
  e.conditions = true;
  e.extended_loops = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("render *"), *b = shape("inspect *"),
              *z = shape("failjob *");
  sg_act_form_t f[] = {{.shape = p, .key = 1, .role = SG_ACT_JOB},
                       {.shape = b, .key = 1},
                       {.shape = z, .key = 1, .role = SG_ACT_JOB, .raw = 7}};
  sg_act_rule_t rule = {.forms = f, .count = 3};
  sg_act_reap_t reap = {0};
  rule.reap = &reap;
  f[1].collect = true;
  sg_act_outcomes_t ok = {{1}};
  reap.accepted = &ok;
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.status == SG_EFFECT_NO_MATCH);
  reap.produced = &ok;
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_REAP_PRODUCER &&
        (paths.witness.prior_status == 7));
  s = "f(){ render A; render B; }; f & wait -n && inspect B";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_UNKNOWN && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void repeated_inspection_cannot_steal_a_second_worker_credit(void) {
  const char *s =
      "render A & render A & wait -n; inspect A; wait -n; inspect A";
  shell_act_entry_t e = job_entry;
  e.next_jobs = true;
  e.saved_results = true;
  e.conditions = true;
  e.extended_loops = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("render *"), *b = shape("inspect *"),
              *z = shape("failjob *");
  sg_act_form_t f[] = {{.shape = p, .key = 1, .role = SG_ACT_JOB},
                       {.shape = b, .key = 1},
                       {.shape = z, .key = 1, .role = SG_ACT_JOB, .raw = 7}};
  sg_act_rule_t rule = {.forms = f, .count = 3};
  sg_act_reap_t reap = {0};
  rule.reap = &reap;
  f[1].collect = true;
  reap.once = true;
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.routes == 2);
  s = "render A & render A & wait -n; inspect A; inspect A";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_REAP_REUSED && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void failed_inspection_can_retry_but_not_use_wrong_key(void) {
  const char *s = "render A & wait -n; inspect A || inspect A";
  shell_act_entry_t e = job_entry;
  e.next_jobs = true;
  e.saved_results = true;
  e.conditions = true;
  e.extended_loops = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("render *"), *b = shape("inspect *"),
              *z = shape("failjob *");
  sg_act_form_t f[] = {{.shape = p, .key = 1, .role = SG_ACT_JOB},
                       {.shape = b, .key = 1},
                       {.shape = z, .key = 1, .role = SG_ACT_JOB, .raw = 7}};
  sg_act_rule_t rule = {.forms = f, .count = 3};
  sg_act_reap_t reap = {0};
  rule.reap = &reap;
  f[1].collect = true;
  sg_act_outcomes_t ok = {{1}};
  reap.once = true;
  reap.credit = &ok;
  f[1].alternative = true;
  f[1].other = 7;
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.routes == 3);
  s = "render A & wait -n; inspect A || inspect B";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_REAP_KEY && (true));
  s = "render A & wait -n; inspect A; inspect A";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_REAP_REUSED && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void bulk_join_loses_every_status_except_the_last(void) {
  const char *s = "render A & a=$!; render B & b=$!; wait \"$a\"; wait \"$b\"";
  shell_act_entry_t e = job_entry;
  e.next_jobs = true;
  e.saved_results = true;
  e.conditions = true;
  e.extended_loops = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("render *"), *b = shape("inspect *"),
              *z = shape("failjob *");
  sg_act_form_t f[] = {{.shape = p, .key = 1, .role = SG_ACT_JOB},
                       {.shape = b, .key = 1},
                       {.shape = z, .key = 1, .role = SG_ACT_JOB, .raw = 7}};
  sg_act_rule_t rule = {.forms = f, .count = 3};
  sg_act_reap_t reap = {0};
  rule.reap = &reap;
  f[1].collect = true;
  reap.require_result = true;
  rule.require_join = true;
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.status == SG_EFFECT_NO_MATCH);
  s = "render A & a=$!; render B & b=$!; wait \"$a\" \"$b\"";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_REAP_DISCARDED &&
        (paths.witness.reported == 2 && paths.witness.discarded == 1));
  s = "render A & a=$!; render B & b=$!; wait";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_REAP_DISCARDED &&
        (paths.witness.discarded == 3));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void outcome_specific_debt_survives_early_abort(void) {
  const char *s =
      "render A & a=$!; failjob B & b=$!; if wait -n; then inspect A; fi; wait";
  shell_act_entry_t e = job_entry;
  e.next_jobs = true;
  e.saved_results = true;
  e.conditions = true;
  e.extended_loops = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("render *"), *b = shape("inspect *"),
              *z = shape("failjob *");
  sg_act_form_t f[] = {{.shape = p, .key = 1, .role = SG_ACT_JOB},
                       {.shape = b, .key = 1},
                       {.shape = z, .key = 1, .role = SG_ACT_JOB, .raw = 7}};
  sg_act_rule_t rule = {.forms = f, .count = 3};
  sg_act_reap_t reap = {0};
  rule.reap = &reap;
  f[1].collect = true;
  sg_act_outcomes_t ok = {{1}};
  reap.accepted = &ok;
  reap.complete = true;
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.status == SG_EFFECT_NO_MATCH);
  s = "set -e; render A & wait -n; false; inspect A";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_REAP_MISSING &&
        (paths.witness.report.aborted && paths.witness.due == 1));
  s = "failjob B & wait -n";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_NO_MATCH && paths.complete && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void empty_next_wait_still_ends_the_handling_window(void) {
  const char *s =
      "render A & a=$!; render B & b=$!; wait -n -p p \"$a\" \"$b\"; if [[ $p "
      "== \"$a\" ]]; then inspect A; else inspect B; fi; wait";
  shell_act_entry_t e = job_entry;
  e.next_jobs = true;
  e.saved_results = true;
  e.conditions = true;
  e.extended_loops = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("render *"), *b = shape("inspect *"),
              *z = shape("failjob *");
  sg_act_form_t f[] = {{.shape = p, .key = 1, .role = SG_ACT_JOB},
                       {.shape = b, .key = 1},
                       {.shape = z, .key = 1, .role = SG_ACT_JOB, .raw = 7}};
  sg_act_rule_t rule = {.forms = f, .count = 3};
  sg_act_reap_t reap = {0};
  rule.reap = &reap;
  f[1].collect = true;
  reap.before_next = true;
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.status == SG_EFFECT_NO_MATCH);
  s = "render A & wait -n; wait -n";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_REAP_OVERWRITTEN &&
        (paths.witness.report.status == 127));
  s = "render A & a=$!; render B & b=$!; wait -n; wait -n";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_REAP_OVERWRITTEN && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void joined_results_can_overrun_the_handling_queue(void) {
  const char *s = "render A & a=$!; render B & b=$!; wait \"$a\"; inspect A; "
                  "wait \"$b\"; inspect B";
  shell_act_entry_t e = job_entry;
  e.next_jobs = true;
  e.saved_results = true;
  e.conditions = true;
  e.extended_loops = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("render *"), *b = shape("inspect *"),
              *z = shape("failjob *");
  sg_act_form_t f[] = {{.shape = p, .key = 1, .role = SG_ACT_JOB},
                       {.shape = b, .key = 1},
                       {.shape = z, .key = 1, .role = SG_ACT_JOB, .raw = 7}};
  sg_act_rule_t rule = {.forms = f, .count = 3};
  sg_act_reap_t reap = {0};
  rule.reap = &reap;
  f[1].collect = true;
  reap.limit_backlog = true;
  reap.backlog = 1;
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.status == SG_EFFECT_NO_MATCH);
  s = "render A & a=$!; render B & b=$!; wait \"$a\"; wait \"$b\"; inspect B";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_REAP_BACKLOG &&
        (paths.witness.peak_backlog == 2 && !paths.witness.report.pending));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void choice_summary_does_not_union_incompatible_collectors(void) {
  const char *s =
      "render A & a=$!; render B & b=$!; wait -n -p p \"$a\" \"$b\"; if [[ $p "
      "== \"$a\" ]]; then inspect A; else inspect B; fi";
  shell_act_entry_t e = job_entry;
  e.next_jobs = true;
  e.saved_results = true;
  e.conditions = true;
  e.extended_loops = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("render *"), *b = shape("inspect *"),
              *z = shape("failjob *");
  sg_act_form_t f[] = {{.shape = p, .key = 1, .role = SG_ACT_JOB},
                       {.shape = b, .key = 1},
                       {.shape = z, .key = 1, .role = SG_ACT_JOB, .raw = 7}};
  sg_act_rule_t rule = {.forms = f, .count = 3};
  sg_act_reap_t reap = {0};
  rule.reap = &reap;
  f[1].collect = true;
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.may_collected == 3 && !paths.must_collected &&
        !paths.may_due && paths.max_backlog == 1);
  s = "render A & a=$!; render B & b=$!; wait -n; wait -n";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_NO_MATCH && paths.complete &&
        (paths.must_due == 3 && paths.max_backlog == 2));
  s = "render A & a=$!; render B & b=$!; wait -n; inspect B";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_REAP_KEY &&
        (!paths.complete && !paths.may_collected));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void outer_wait_guard_survives_an_inner_join(void) {
  const char *s = "render A & a=$!; failjob B & b=$!; if wait \"$a\"; then "
                  "wait \"$b\"; inspect A; fi";
  shell_act_entry_t e = job_entry;
  e.next_jobs = true;
  e.saved_results = true;
  e.conditions = true;
  e.extended_loops = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("render *"), *b = shape("inspect *"),
              *z = shape("failjob *");
  sg_act_form_t f[] = {{.shape = p, .key = 1, .role = SG_ACT_JOB},
                       {.shape = b, .key = 1},
                       {.shape = z, .key = 1, .role = SG_ACT_JOB, .raw = 7}};
  sg_act_rule_t rule = {.forms = f, .count = 3};
  sg_act_reap_t reap = {0};
  rule.reap = &reap;
  f[1].collect = true;
  sg_act_outcomes_t ok = {{1}};
  reap.by_guard = true;
  reap.accepted = &ok;
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.status == SG_EFFECT_NO_MATCH);
  s = "render A & a=$!; render B & b=$!; wait \"$a\"; if true; then inspect A; "
      "fi";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_REAP_SOURCE && (true));
  s = "render A & a=$!; failjob B & b=$!; if wait \"$b\"; then true; else wait "
      "\"$a\"; inspect B; fi";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_REAP_STATUS &&
        (paths.witness.prior_status == 7));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void stored_case_retrieves_the_specific_retired_job(void) {
  const char *s = "render A & a=$!; render B & b=$!; wait \"$a\"; rc=$?; wait "
                  "\"$b\"; case $rc in 0) inspect A;; esac";
  shell_act_entry_t e = job_entry;
  e.next_jobs = true;
  e.saved_results = true;
  e.conditions = true;
  e.extended_loops = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("render *"), *b = shape("inspect *"),
              *z = shape("failjob *");
  sg_act_form_t f[] = {{.shape = p, .key = 1, .role = SG_ACT_JOB},
                       {.shape = b, .key = 1},
                       {.shape = z, .key = 1, .role = SG_ACT_JOB, .raw = 7}};
  sg_act_rule_t rule = {.forms = f, .count = 3};
  sg_act_reap_t reap = {0};
  rule.reap = &reap;
  f[1].collect = true;
  reap.by_case = true;
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.status == SG_EFFECT_NO_MATCH);
  s = "render A & a=$!; render B & b=$!; wait \"$a\"; rc=0; case $rc in 0) "
      "inspect A;; esac";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_REAP_SOURCE && (true));
  s = "render A & a=$!; render B & b=$!; wait \"$a\"; rc=$?; wait \"$b\"; case "
      "$rc in 0) inspect B;; esac";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_REAP_KEY && (true));
  reap.by_guard = true;
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_UNKNOWN && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void copied_completion_handle_needs_a_prior_report(void) {
  const char *s = "render A & a=$!; render B & b=$!; wait -n -p p \"$a\"; "
                  "saved=$p; wait -n -p p \"$b\"; inspect A";
  shell_act_entry_t e = job_entry;
  e.next_jobs = true;
  e.saved_results = true;
  e.conditions = true;
  e.extended_loops = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("render *"), *b = shape("inspect *"),
              *z = shape("failjob *");
  sg_act_form_t f[] = {{.shape = p, .key = 1, .role = SG_ACT_JOB},
                       {.shape = b, .key = 1},
                       {.shape = z, .key = 1, .role = SG_ACT_JOB, .raw = 7}};
  sg_act_rule_t rule = {.forms = f, .count = 3};
  sg_act_reap_t reap = {0};
  rule.reap = &reap;
  f[1].collect = true;
  reap.handle = (sg_effect_operand_bytes_t){"saved", 5};
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.status == SG_EFFECT_NO_MATCH);
  s = "render A & a=$!; render B & b=$!; saved=$a; wait \"$b\"; inspect A";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_REAP_SOURCE && (true));
  s = "render A & a=$!; render B & b=$!; wait \"$a\"; saved=123; inspect A";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_UNKNOWN && (true));
  s = "render A & a=$!; render B & b=$!; saved=$b; wait \"$b\"; inspect A";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_REAP_KEY && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void pid_capture_requires_the_actual_wait_assignment(void) {
  const char *s = "render A & wait -n -p job; inspect A";
  shell_act_entry_t e = job_entry;
  e.next_jobs = true;
  e.saved_results = true;
  e.conditions = true;
  e.extended_loops = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("render *"), *b = shape("inspect *"),
              *z = shape("failjob *");
  sg_act_form_t f[] = {{.shape = p, .key = 1, .role = SG_ACT_JOB},
                       {.shape = b, .key = 1},
                       {.shape = z, .key = 1, .role = SG_ACT_JOB, .raw = 7}};
  sg_act_rule_t rule = {.forms = f, .count = 3};
  sg_act_reap_t reap = {0};
  rule.reap = &reap;
  f[1].collect = true;
  reap.destination = (sg_effect_operand_bytes_t){"job", 3};
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.status == SG_EFFECT_NO_MATCH);
  s = "render A & wait -n -p p; inspect A";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_REAP_DESTINATION && (true));
  s = "render A & a=$!; job=$a; wait \"$a\"; inspect A";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_REAP_DESTINATION && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void older_submission_cannot_be_bypassed_by_a_faster_peer(void) {
  const char *s = "render A & a=$!; render B & b=$!; wait \"$a\"; inspect A; "
                  "wait \"$b\"; inspect B";
  shell_act_entry_t e = job_entry;
  e.next_jobs = true;
  e.saved_results = true;
  e.conditions = true;
  e.extended_loops = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("render *"), *b = shape("inspect *"),
              *z = shape("failjob *");
  sg_act_form_t f[] = {{.shape = p, .key = 1, .role = SG_ACT_JOB},
                       {.shape = b, .key = 1},
                       {.shape = z, .key = 1, .role = SG_ACT_JOB, .raw = 7}};
  sg_act_rule_t rule = {.forms = f, .count = 3};
  sg_act_reap_t reap = {0};
  rule.reap = &reap;
  f[1].collect = true;
  reap.ordered = true;
  reap.complete = true;
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.status == SG_EFFECT_NO_MATCH);
  s = "render A & a=$!; render B & b=$!; wait \"$b\"; inspect B; wait \"$a\"; "
      "inspect A";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_REAP_ORDER &&
        (paths.witness.joined_worker == 1));
  s = "render A & a=$!; render B & b=$!; wait -n -p p \"$a\" \"$b\"; if [[ $p "
      "== \"$a\" ]]; then inspect A; else inspect B; fi";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_REAP_ORDER && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void parallel_equal_keys_need_commuting_changes(void) {
  const char *s = "inc n & inc n & wait";
  shell_act_entry_t e = job_entry;
  e.next_jobs = true;
  e.saved_results = true;
  e.conditions = true;
  e.extended_loops = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("inc *"), *b = shape("setval *"), *z = shape("skip *");
  sg_act_form_t f[] = {{.shape = p, .key = 1, .role = SG_ACT_JOB},
                       {.shape = b, .key = 1},
                       {.shape = z, .key = 1, .role = SG_ACT_JOB, .raw = 7}};
  sg_act_rule_t rule = {.forms = f, .count = 3};
  sg_act_update_t add = {.family = 1, .scale = 1, .offset = 1},
                  assign = {.family = 1, .offset = 0}, inert = {0};
  sg_act_parallel_t parallel = {0};
  rule.parallel = &parallel;
  f[0].role = f[2].role = SG_ACT_OTHER;
  f[0].update = &add;
  f[1].update = &assign;
  f[2].update = &inert;
  f[2].raw = 0;
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.status == SG_EFFECT_NO_MATCH);
  s = "inc n & setval n & wait";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_PARALLEL_ORDER &&
        (paths.witness.prior_worker == 1 && paths.witness.current_worker == 2));
  s = "inc n & wait; setval n";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_NO_MATCH && paths.complete && (true));
  s = "inc n & setval n";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_PARALLEL_ORDER && (true));
  s = "inc n & setval m & wait";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_NO_MATCH && paths.complete && (true));
  s = "inc n & inc n & wait";
  parallel.exclusive = true;
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_PARALLEL_ORDER && (true));
  f[0].update = NULL;
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_UNKNOWN && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void signed_updates_use_live_arguments_and_reject_overflow(void) {
  const char *s = "n=0; inc counter \"$n\" & setval counter & wait";
  shell_act_entry_t e = job_entry;
  e.next_jobs = true;
  e.saved_results = true;
  e.conditions = true;
  e.extended_loops = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("inc * *"), *b = shape("setval *"),
              *z = shape("skip *");
  sg_act_form_t f[] = {{.shape = p, .key = 1, .role = SG_ACT_JOB},
                       {.shape = b, .key = 1},
                       {.shape = z, .key = 1, .role = SG_ACT_JOB, .raw = 7}};
  sg_act_rule_t rule = {.forms = f, .count = 3};
  sg_act_update_t add = {.family = 1, .scale = 1, .offset = 1},
                  assign = {.family = 1, .offset = 0}, inert = {0};
  sg_act_parallel_t parallel = {0};
  rule.parallel = &parallel;
  f[0].role = f[2].role = SG_ACT_OTHER;
  f[0].update = &add;
  f[1].update = &assign;
  f[2].update = &inert;
  f[2].raw = 0;
  add.value = 2;
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.status == SG_EFFECT_NO_MATCH);
  s = "inc counter -2147483648 & setval counter & wait";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_PARALLEL_ORDER && (true));
  s = "inc counter 2147483648 & wait";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_UNKNOWN && (true));
  s = "inc counter 01 & wait";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_UNKNOWN && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void nonzero_worker_outcome_may_still_commit(void) {
  const char *s = "inc n & setval n & wait";
  shell_act_entry_t e = job_entry;
  e.next_jobs = true;
  e.saved_results = true;
  e.conditions = true;
  e.extended_loops = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("inc *"), *b = shape("setval *"), *z = shape("skip *");
  sg_act_form_t f[] = {{.shape = p, .key = 1, .role = SG_ACT_JOB},
                       {.shape = b, .key = 1},
                       {.shape = z, .key = 1, .role = SG_ACT_JOB, .raw = 7}};
  sg_act_rule_t rule = {.forms = f, .count = 3};
  sg_act_update_t add = {.family = 1, .scale = 1, .offset = 1},
                  assign = {.family = 1, .offset = 0}, inert = {0};
  sg_act_parallel_t parallel = {0};
  rule.parallel = &parallel;
  f[0].role = f[2].role = SG_ACT_OTHER;
  f[0].update = &add;
  f[1].update = &assign;
  f[2].update = &inert;
  f[2].raw = 0;
  f[1].raw = 7;
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.status == SG_EFFECT_NO_MATCH);
  sg_act_outcomes_t commit = {{128}};
  assign.commits = &commit;
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_PARALLEL_ORDER && (true));
  commit.bits[0] = 0;
  f[1].alternative = true;
  f[1].other = 0;
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_NO_MATCH && paths.complete &&
        (paths.routes == 2));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void finite_order_checks_all_states_and_refuses_incomplete_models(void) {
  const char *s = "inc k & setval k & wait";
  shell_act_entry_t e = job_entry;
  e.next_jobs = true;
  e.saved_results = true;
  e.conditions = true;
  e.extended_loops = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("inc *"), *b = shape("setval *"), *z = shape("skip *");
  sg_act_form_t f[] = {{.shape = p, .key = 1, .role = SG_ACT_JOB},
                       {.shape = b, .key = 1},
                       {.shape = z, .key = 1, .role = SG_ACT_JOB, .raw = 7}};
  sg_act_rule_t rule = {.forms = f, .count = 3};
  sg_act_update_t add = {.family = 1, .scale = 1, .offset = 1},
                  assign = {.family = 1, .offset = 0}, inert = {0};
  sg_act_parallel_t parallel = {0};
  rule.parallel = &parallel;
  f[0].role = f[2].role = SG_ACT_OTHER;
  f[0].update = &add;
  f[1].update = &assign;
  f[2].update = &inert;
  f[2].raw = 0;
  unsigned char flip[] = {1, 0}, identity[] = {0, 1}, zero[] = {0, 0};
  (void)zero;
  sg_act_map_t m = {.count = 2, .next = flip},
               n = {.count = 2, .next = identity};
  add = (sg_act_update_t){.family = 1, .map = &m};
  assign = (sg_act_update_t){.family = 1, .map = &n};
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.status == SG_EFFECT_NO_MATCH);
  n.next = zero;
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_PARALLEL_ORDER && (true));
  n.count = 1;
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_UNKNOWN && (true));
  n.count = 2;
  zero[1] = 7;
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_UNKNOWN && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void read_before_write_may_expose_a_different_value(void) {
  const char *s = "inc k & setval k & wait";
  shell_act_entry_t e = job_entry;
  e.next_jobs = true;
  e.saved_results = true;
  e.conditions = true;
  e.extended_loops = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("inc *"), *b = shape("setval *"), *z = shape("skip *");
  sg_act_form_t f[] = {{.shape = p, .key = 1, .role = SG_ACT_JOB},
                       {.shape = b, .key = 1},
                       {.shape = z, .key = 1, .role = SG_ACT_JOB, .raw = 7}};
  sg_act_rule_t rule = {.forms = f, .count = 3};
  sg_act_update_t add = {.family = 1, .scale = 1, .offset = 1},
                  assign = {.family = 1, .offset = 0}, inert = {0};
  sg_act_parallel_t parallel = {0};
  rule.parallel = &parallel;
  f[0].role = f[2].role = SG_ACT_OTHER;
  f[0].update = &add;
  f[1].update = &assign;
  f[2].update = &inert;
  f[2].raw = 0;
  unsigned char flip[] = {1, 0}, identity[] = {0, 1}, zero[] = {0, 0};
  (void)zero;
  sg_act_map_t m = {.count = 2, .next = flip},
               n = {.count = 2, .next = identity};
  add = (sg_act_update_t){.family = 1, .map = &m};
  assign = (sg_act_update_t){.family = 1, .map = &n};
  n.observe = zero;
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.status == SG_EFFECT_NO_MATCH);
  n.observe = identity;
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_PARALLEL_ORDER && (true));
  s = "setval k & inc k & wait";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_PARALLEL_ORDER && (true));
  s = "inc k & wait; setval k";
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_NO_MATCH && paths.complete && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void unreachable_states_need_a_closed_domain(void) {
  const char *s = "inc k & setval k & wait";
  shell_act_entry_t e = job_entry;
  e.next_jobs = true;
  e.saved_results = true;
  e.conditions = true;
  e.extended_loops = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("inc *"), *b = shape("setval *"), *z = shape("skip *");
  sg_act_form_t f[] = {{.shape = p, .key = 1, .role = SG_ACT_JOB},
                       {.shape = b, .key = 1},
                       {.shape = z, .key = 1, .role = SG_ACT_JOB, .raw = 7}};
  sg_act_rule_t rule = {.forms = f, .count = 3};
  sg_act_update_t add = {.family = 1, .scale = 1, .offset = 1},
                  assign = {.family = 1, .offset = 0}, inert = {0};
  sg_act_parallel_t parallel = {0};
  rule.parallel = &parallel;
  f[0].role = f[2].role = SG_ACT_OTHER;
  f[0].update = &add;
  f[1].update = &assign;
  f[2].update = &inert;
  f[2].raw = 0;
  unsigned char x[] = {0, 2, 1}, y[] = {0, 1, 1};
  sg_act_map_t m = {.count = 3, .next = x, .domain = 1},
               n = {.count = 3, .next = y, .domain = 1};
  add = (sg_act_update_t){.family = 2, .map = &m};
  assign = (sg_act_update_t){.family = 2, .map = &n};
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.status == SG_EFFECT_NO_MATCH);
  m.domain = n.domain = 0;
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_PARALLEL_ORDER && (true));
  m.domain = n.domain = 2;
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_UNKNOWN && (true));
  m.domain = 1;
  n.domain = 7;
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_UNKNOWN && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

static void rejected_requests_are_not_implicitly_inert(void) {
  const char *s = "inc n & setval n & wait";
  shell_act_entry_t e = job_entry;
  e.next_jobs = true;
  e.saved_results = true;
  e.conditions = true;
  e.extended_loops = true;
  e.case_dispatch = true;
  e.scalar_output = true;
  st_policy_t *p = shape("inc *"), *b = shape("setval *"), *z = shape("skip *");
  sg_act_form_t f[] = {{.shape = p, .key = 1, .role = SG_ACT_JOB},
                       {.shape = b, .key = 1},
                       {.shape = z, .key = 1, .role = SG_ACT_JOB, .raw = 7}};
  sg_act_rule_t rule = {.forms = f, .count = 3};
  sg_act_update_t add = {.family = 1, .scale = 1, .offset = 1},
                  assign = {.family = 1, .offset = 0}, inert = {0};
  sg_act_parallel_t parallel = {0};
  rule.parallel = &parallel;
  f[0].role = f[2].role = SG_ACT_OTHER;
  f[0].update = &add;
  f[1].update = &assign;
  f[2].update = &inert;
  f[2].raw = 0;
  f[1].raw = 7;
  sg_act_update_t effect = add;
  assign.otherwise = &effect;
  sg_act_paths_t paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.complete && paths.status == SG_EFFECT_NO_MATCH);
  effect.offset = 0;
  effect.scale = 0;
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_MATCH &&
        paths.witness.finding == SG_ACT_PARALLEL_ORDER && (true));
  effect.family = 2;
  paths = sg_act_paths(s, strlen(s), &e, &rule);
  CHECK(paths.status == SG_EFFECT_UNKNOWN && (true));
  st_policy_free(p);
  st_policy_free(b);
  st_policy_free(z);
}

int main(void) {
  rejected_requests_are_not_implicitly_inert();
  unreachable_states_need_a_closed_domain();
  read_before_write_may_expose_a_different_value();
  finite_order_checks_all_states_and_refuses_incomplete_models();
  nonzero_worker_outcome_may_still_commit();
  signed_updates_use_live_arguments_and_reject_overflow();
  parallel_equal_keys_need_commuting_changes();
  older_submission_cannot_be_bypassed_by_a_faster_peer();
  pid_capture_requires_the_actual_wait_assignment();
  copied_completion_handle_needs_a_prior_report();
  stored_case_retrieves_the_specific_retired_job();
  outer_wait_guard_survives_an_inner_join();
  choice_summary_does_not_union_incompatible_collectors();
  joined_results_can_overrun_the_handling_queue();
  empty_next_wait_still_ends_the_handling_window();
  outcome_specific_debt_survives_early_abort();
  bulk_join_loses_every_status_except_the_last();
  failed_inspection_can_retry_but_not_use_wrong_key();
  repeated_inspection_cannot_steal_a_second_worker_credit();
  worker_tail_cannot_hide_a_failed_render();
  inverted_wait_does_not_authorize_failed_output();
  next_result_inspects_only_its_completed_worker();
  loop_result_keeps_last_reached_wait_owner();
  function_return_propagates_only_proved_wait_bytes();
  saved_case_does_not_inherit_the_latest_join();
  wait_guard_is_not_a_stale_join_snapshot();
  function_local_wait_destination_restores_outer_handle();
  negated_wait_retains_the_failing_child();
  retirement_sets_preserve_unselected_work();
  next_choice_preserves_status_and_identity();
  wait_assignment_is_atomic_after_operand_expansion();
  next_wait_respects_the_actual_subset();
  next_wait_singleton_and_no_child_are_distinct();
  saved_handle_has_presence_not_numeric_bytes();
  saved_handle_equality_survives_retirement();
  post_wait_view_is_borrowed_only_in_the_joining_shell();
  ordered_wait_identifies_only_the_final_supplier();
  reused_ledger_does_not_inherit_alternative_receipts();
  paired_postings_distinguish_equal_totals_and_sets();
  paired_ledger_ignores_hidden_and_reordered_state();
  partial_walks_publish_no_resource_extrema();
  retention_observes_intermediate_ancestor_loss();
  multi_stage_derivation_requires_every_live_ancestor();
  reissuing_the_same_version_breaks_derivation();
  handoff_releases_only_the_selected_source_on_commit();
  peer_requirement_binds_the_actual_second_operand();
  earlier_open_revokes_even_if_the_next_open_fails();
  wrong_guard_cannot_authorize_a_matching_revision();
  child_shell_receipts_are_not_parent_local();
  loop_pass_proofs_do_not_cross_continue();
  revision_cannot_escape_its_producing_call();
  pending_receipt_cannot_disappear_on_overwrite();
  failed_delivery_can_retry_before_consuming_proof();
  failed_rewrite_policy_selects_revocation_edge();
  equal_version_on_another_artifact_is_not_proof();
  token_window_closes_on_accepted_retry();
  duplicate_receipts_do_not_double_post();
  retry_class_follows_token_not_last_command();
  masked_failure_cannot_discharge_a_different_token();
  success_closes_only_the_selected_retry_chain();
  stable_token_spends_one_logical_operation();
  retry_cannot_change_payload_under_one_token();
  token_cannot_migrate_across_keys();
  attempt_budget_counts_rejected_attempts_not_just_successes();
  combined_outstanding_limit_releases_after_reversal();
  failed_invoice_must_leave_no_partial_charge();
  rejected_attempt_still_touches_frozen_ledger();
  failed_checkpoint_does_not_certify_an_invoice();
  overposting_cannot_be_repaired_later();
  quantity_parser_rejects_noncanonical_data();
  reversal_never_uses_a_later_credit();
  invoice_obligations_persist_past_the_last_seal();
  invoice_compares_per_key_multiplicity();
  exclusive_branches_never_cross_spend_keys();
  cleanup_cannot_erase_an_invalid_transition();
  rollback_must_restore_prior_set_bits();
  failed_publication_takes_the_rollback_contract();
  closed_manifest_rejects_spurious_work();
  untouched_manifest_keys_still_need_cleanup();
  pending_cleanup_survives_errexit();
  failed_revision_revokes_prior_approval();
  commit_partition_uses_raw_byte();
  barrier_requires_all_outstanding_keys();
  keyed_protocol_does_not_borrow_other_resources();
  repeated_content_does_not_hide_the_retired_offset();
  equal_byte_counts_do_not_hide_extra_probes();
  summary_projection_reveals_only_shape();
  private_steps_do_not_fragment_the_public_stream();
  trace_sees_trimmed_bytes_and_failed_collection();
  open_projection_includes_failed_setup();
  reverted_changes_can_be_publicly_visible();
  visible_live_equality_is_not_durable_equality();
  matching_trace_sets_do_not_pair_different_inputs();
  equal_public_calls_may_have_different_time_bounds();
  automatic_exit_has_its_own_projection();
  equal_status_sets_can_correlate_with_different_events();
  guarded_call_projection_distinguishes_suppressed_exit();
  dispatch_projection_survives_subject_rebinding();
  public_pass_keys_are_frozen();
  formal_projection_uses_entry_not_remaining_vector();
  equal_paths_can_have_distinct_offsets();
  channel_projection_ignores_private_setup_history();
  public_executable_separates_path_overrides();
  outcome_filter_controls_activity_count();
  launch_projection_distinguishes_empty_from_absent();
  distinct_failures_can_share_a_public_class();
  visible_status_is_not_the_final_shell_byte();
  projection_follows_actual_function_splices();
  public_fields_keep_empty_and_separated_words();
  equal_sets_can_have_different_branch_weights();
  equal_languages_do_not_prove_constant_activity();
  subset_accepts_removed_but_not_new_public_behaviors();
  difference_identifies_a_concrete_missing_route();
  public_activity_ignores_only_declared_private_events();
  conditional_pipeline_members_share_one_fresh_group();
  arithmetic_guard_refuses_mutating_names();
  conditional_length_units_follow_locale();
  logical_guards_skip_unreached_unknowns();
  conditional_sparse_values_follow_mutation();
  condition_fallback_does_not_read_unused_name();
  conditional_numbers_are_not_test_strings();
  present_empty_is_not_past_end();
  shift_changes_conditional_arity_and_values();
  saved_status_survives_intervening_success();
  conditional_status_reads_the_prior_command();
  patterns_compare_values_not_source_spellings();
  presence_observes_shadow_and_restoration();
  unset_expands_empty_not_unknown();
  quoted_star_and_dynamic_rhs_are_literals();
  conditional_selects_one_exact_scalar();
  ack_cannot_borrow_a_later_repaired_transcript();
  successful_journal_cannot_contain_uncredited_bytes();
  queue_verbatim_detects_ifs_loss();
  queue_credit_needs_the_actual_output_channel();
  balanced_global_counts_cannot_hide_a_split_cycle();
  empty_required_column_survives_exact_arity();
  separator_in_an_operand_creates_an_extra_column();
  encoder_groups_need_complete_tuples();
  column_join_preserves_explicit_empties();
  escaped_lines_are_one_record_but_raw_lines_are_two();
  encoder_terminator_belongs_to_each_actual_call();
  direct_output_needs_an_explicit_declaration();
  failed_opens_are_separate_transcripts();
  cancellation_limits_source_demands();
  transcript_follows_format_origin();
  empty_number_writes_zero_but_fails();
  explicit_empty_is_not_implicit_padding();
  empty_record_between_calls_is_visible();
  record_width_includes_a_partial_tail();
  repeated_formats_count_records_not_calls();
  transcript_framing_can_cross_calls();
  raw_line_breaks_split_a_single_audit_event();
  output_budget_counts_real_passes();
  zero_byte_emissions_are_distinct_events();
  one_open_persists_across_function_calls();
  append_requires_the_selected_handle();
  stream_filters_inherited_channels();
  transcript_follows_open_handles();
  capture_loss_changes_the_transcript();
  print_actual_sparse_rows_and_defaults();
  failed_print_setup_selects_recovery();
  printf_option_end_is_a_real_argument();
  stream_output_is_not_an_external_request();
  negative_stars_keep_unclipped_text();
  numeric_bases_are_not_decimal_text();
  signed_conversion_refuses_overflow();
  star_fields_are_consumed_each_pass();
  field_width_handles_implicit_values();
  byte_precision_does_not_count_delimiters();
  byte_conversions_preserve_explicit_empties();
  cancellation_drops_the_format_suffix();
  binary_operands_do_not_reparse_percent();
  format_bytes_keep_nul_boundaries();
  format_escaping_is_not_a_field();
  reuse_distinguishes_empty_from_missing();
  format_accepts_actual_bytes_only();
  a_late_dispatch_cannot_repair_the_previous_read_boundary();
  queue_ack_outcome_projection_distinguishes_masked_failures();
  queue_reconciliation_is_a_boundary_not_an_exit_check();
  queue_backpressure_peaks_before_a_late_acknowledgement();
  failed_acknowledgement_is_a_debt_on_exposed_success();
  retired_rows_cannot_be_resubmitted_on_a_failing_retry();
  physical_revision_cannot_rely_on_old_success();
  physical_ack_requires_the_whole_prefix_not_a_high_water_mark();
  exhaustive_delivery_masks_exclude_uncredited_routes();
  physical_retry_budget_includes_failed_results();
  sibling_pass_cannot_use_an_old_guard_value();
  old_alias_loses_freshness_after_a_terminal_probe();
  raw_eof_failure_survives_a_successful_recovery_branch();
  loop_rows_follow_the_frozen_list_not_a_rebound_slot();
  row_coordinates_survive_nested_argument_slices();
  delivery_cannot_splice_fields_from_different_reads();
  queue_prefix_order_is_checked_at_each_credit();
  delivery_credit_is_not_shell_success();
  equal_payloads_may_be_distinct_occurrences();
  assigned_partial_tail_is_not_necessarily_dispatched();
  equal_text_is_not_read_provenance();
  read_masks_observe_branch_specific_consumption();
  queue_single_open_accepts_dups_but_not_replacement();
  worker_must_not_consume_the_queue_descriptor();
  reopened_queue_is_not_another_input_domain();
  partial_byte_reads_are_not_whole_queue_entries();
  queue_coverage_detects_rows_taken_by_a_worker();
  nonraw_reads_do_not_copy_ambiguous_decoded_origins();
  implicit_reply_is_a_real_ordinary_binding();
  unterminated_queue_row_can_recover_through_bracket_guard();
  read_redirect_numbers_never_become_option_values();
  counted_reads_share_the_active_character_mode();
  nul_and_ascii_delimiters_keep_offsets_and_empty_records();
  temporary_read_separator_does_not_change_the_next_read();
  read_setup_failure_retains_the_old_value_and_cursor();
  activation_read_preserves_partial_assignment_and_consumed_status();
  complete_scan_requires_exhaustion_even_on_success();
  rewind_needs_a_capability_not_just_finite_bytes();
  failed_consumer_can_advance_a_partial_prefix();
  scan_restarts_need_independent_open_descriptions();
  offset_belongs_to_the_inherited_description();
  successful_tool_result_is_not_a_full_read();
  record_consumption_includes_empty_lines_and_partial_tails();
  input_demands_share_duplicate_cursors_not_fresh_opens();
  feed_identity_survives_duplication_and_fresh_opens();
  raw_read_uses_decoder_offsets_including_empty_and_partial_fields();
  capture_use_checks_dynamic_activation_not_definition_identity();
  receipt_from_prior_iteration_cannot_authorize_next_pass();
  loop_receipt_follows_snapshot_not_rebound_source();
  receipt_coordinates_follow_shifted_and_replaced_arguments();
  capture_refresh_is_scoped_to_the_same_key();
  capture_receipts_do_not_transfer_across_keys();
  capture_use_checks_raw_result_even_if_declaration_masked_it();
  capture_receipt_is_not_an_equal_reassignment();
  missing_string_and_explicit_empty_do_not_share_supply_evidence();
  capture_budget_charges_bytes_discarded_by_the_shell();
  captured_environment_observes_export_visibility();
  entry_getter_can_restore_each_distinct_snapshot();
  three_way_query_distinguishes_empty_from_failure();
  masked_capture_policy_keeps_original_raw_byte();
  declaration_success_is_distinct_from_producer_success();
  capture_output_can_retain_argument_origin();
  capture_failure_never_borrows_success_bytes();
  assignment_substitution_preserves_nonzero_output_and_status();
  capture_double_dash_keeps_dash_led_literal();
  capture_reads_only_selected_cells_and_defaults();
  local_capture_can_read_the_outer_destination();
  quoted_capture_preserves_spaces_and_interior_lines();
  significant_newlines_are_checked_before_later_writes();
  format_escape_loss_is_added_to_actual_argument_newlines();
  capture_trims_the_entire_final_run_not_the_interior();
  capture_projection_preserves_interior_bytes_and_rejects_nul();
  precision_removes_only_unemitted_marked_bytes();
  format_origin_not_equal_format_text();
  output_budget_counts_actual_bytes_not_characters();
  exported_shadow_is_not_private_output();
  output_policy_requires_the_resolved_name();
  output_policy_compares_actual_writer_and_target_owner();
  negated_output_assignment_is_not_rolled_back();
  local_export_exposes_printf_output_only_inside_the_frame();
  local_inherit_copies_before_callee_mutation();
  indirect_local_names_are_checked_after_expansion();
  local_list_freezes_names_before_installing_shadows();
  printf_end_of_options_protects_dash_formats();
  dynamic_string_precision_consumes_its_own_argument();
  printf_destination_may_be_a_live_array_element();
  printf_choices_bind_the_selected_target();
  printf_reuse_skips_empty_fields_without_concatenating_sources();
  printf_precision_truncates_bytes_not_characters();
  printf_string_preserves_the_operand_source_not_the_format();
  printf_writes_the_nearest_local_and_restores_the_parent();
  uninitialized_local_shadows_without_assignment();
  crash_cut_needs_the_actual_durable_volume();
  rewriting_a_scratch_block_breaks_downstream_origin();
  later_repairs_cannot_justify_an_early_consumer();
  ordered_move_choice_depends_on_actual_direction_field();
  snapshot_move_reads_the_current_not_entry_volume();
  failed_backward_move_changes_only_the_completed_suffix();
  volume_postcondition_tracks_scratch_copies();
  ordered_copy_preserves_unread_input_not_just_ranges();
  pipeline_reservations_reset_between_groups();
  reservations_use_each_worker_high_water_mark();
  join_cost_uses_the_retired_set();
  submission_cost_applies_without_external_requests();
  delayed_availability_does_not_consume_compute_time();
  worker_time_budget_accumulates_across_lanes();
  stage_deadline_is_not_a_global_completion_test();
  maintenance_ranges_do_not_publish_short_prefixes();
  nonzero_cost_can_exhaust_a_recovery_window();
  pipeline_window_uses_parallel_stage_completion();
  selective_wait_does_not_serialize_other_workers();
  maintenance_cost_follows_actual_activation();
  service_preconditions_check_unflushed_reads();
  service_terminal_contract_uses_exposed_script_status();
  service_entry_cuts_include_zero_request_routes();
  volatile_repair_does_not_restore_durable_backups();
  retention_vectors_resolve_names_under_function_forwarding();
  retiring_one_shared_root_preserves_other_dependencies();
  shared_backup_dependencies_are_not_one_hop();
  service_aliases_cannot_double_assign_one_resource();
  declarative_flush_distinguishes_payload_from_reference();
  sibling_writes_cannot_supply_vector_preconditions();
  service_vectors_have_no_intermediate_commit();
  service_updates_bind_dynamic_loop_values();
  service_projections_refuse_partial_sets();
  restore_operation_keeps_independent_changes();
  service_probes_constrain_branch_replay();
  service_entry_choice_survives_nested_calls();
  durability_is_not_volatile_presence();
  durable_reference_cannot_precede_its_payload();
  failed_changes_can_leave_staged_facts();
  service_commit_can_use_nonzero_protocol_bytes();
  quorum_counts_only_eligible_members();
  weight_rebalance_is_never_split_at_a_single_commit();
  rolling_upgrades_cannot_ignore_stragglers();
  restore_compares_only_selected_observables();
  service_exit_debts_follow_raw_results();
  service_preconditions_follow_actual_function_calls();
  prefix_coverage_is_not_merged_into_impossible_witnesses();
  failed_acknowledgement_does_not_authorize_publication();
  later_acknowledgement_cannot_repair_a_missed_pass_deadline();
  attempt_limits_are_local_to_manifest_occurrences();
  revision_reopens_exact_record_without_erasing_neighbors();
  unacknowledged_success_survives_early_exit_but_not_a_hole_above_it();
  successful_ack_cannot_roll_back_to_a_shorter_prefix();
  late_duplicate_post_cannot_repair_premature_reconciliation();
  acknowledging_the_maximum_is_not_prefix_coverage();
  indexed_append_preserves_untouched_cell_versions();
  indexed_search_distinguishes_temporary_and_restored_paths();
  array_source_selection_keeps_version_and_temporary_argument();
  element_length_preserves_locale_uncertainty();
  arithmetic_array_guard_reloads_after_each_removal();
  local_array_shadows_for_descendants_and_unwinds_on_return();
  stale_equal_cell_cannot_authorize_dispatch();
  array_generation_is_per_cell_not_per_name();
  complete_array_policy_cannot_be_vacuous_on_omitted_slots();
  same_bytes_cannot_exchange_array_owners();
  dispatch_must_use_the_value_paired_with_the_visited_key();
  array_iteration_context_is_a_snapshot_not_a_live_lookup();
  indexed_choices_preserve_empty_versus_absent_branches();
  indexed_setup_fails_before_invocation_and_restores_handles();
  quoted_array_pattern_is_literal_and_reloaded_on_retest();
  indexed_transfer_counts_do_not_reparse_shell_code();
  negative_sparse_slices_recompute_after_deletion();
  array_slice_uses_subscripts_for_offset_and_members_for_length();
  sparse_cardinality_tracks_holes_and_empty_cells();
  array_presence_does_not_use_element_truthiness();
  case_element_is_frozen_across_arm_updates();
  whole_array_unset_preserves_unrelated_slot_handles();
  unset_changes_the_live_maximum_not_existing_snapshots();
  indexed_update_preserves_other_cells_and_negative_aliases();
  parallel_assignment_reads_original_sparse_domain();
  element_assignment_freezes_supplier_across_replacement();
  index_parameters_keep_their_own_invocation();
  sparse_dispatch_visits_only_defined_indices();
  quoted_hole_is_one_empty_argument_not_a_missing_word();
  indexed_vectors_are_opt_in_and_do_not_create_phantom_fields();
  indexed_initializer_requires_a_complete_bounded_plan();
  array_replacement_reads_old_values_and_commits_as_unit();
  dynamic_subscripts_are_checked_decimal_values();
  mixed_array_expansion_projects_populated_indices_only();
  indexed_storage_cannot_be_coerced_to_scalar();
  sparse_negative_offsets_count_holes();
  sparse_cells_preserve_order_and_replacement();
  branch_failure_transfer_rejects_literal_and_masked_exits();
  failed_handler_can_retry_but_not_double_credit();
  comparison_true_does_not_authorize_all_nonzero_outcomes();
  handler_key_must_belong_to_guard_not_latest_nested_request();
  negative_guard_needs_handler_even_when_else_is_absent();
  selected_events_require_active_branch_not_prior_guard();
  consumer_requires_real_comparison_of_latest_lookup();
  comparison_identity_is_not_the_boolean_status();
  targeted_guard_is_not_implicitly_the_innermost();
  guard_source_cannot_be_substituted_by_constant_success();
  each_iteration_gets_a_fresh_guard_owner();
  decision_chain_inherits_negative_and_positive_guards();
  stage_return_bypasses_aggregate_and_preserves_ordinal();
  pipeline_comparison_reads_same_group_twice();
  stored_pipeline_handler_uses_original_key();
  stored_stage_survives_later_pipeline_and_copy();
  stage_selection_refuses_stale_and_out_of_range_evidence();
  pipeline_provenance_follows_rightmost_determining_stage();
  elif_suppresses_errexit_only_in_reached_guards();
  arity_test_sees_each_shifted_root_and_function_count();
  quoted_exit_and_return_forward_actual_status();
  immediate_status_test_is_not_a_saved_or_previous_guard();
  saved_predicates_preserve_numeric_string_and_error_results();
  saved_transfer_traverses_two_loop_owners();
  status_shift_handles_zero_and_failure_atomically();
  decimal_lengths_use_canonical_unsigned_bytes();
  handler_partition_observes_saved_status();
  literal_and_negated_zero_cannot_forge_saved_external_handler();
  same_byte_new_producer_revokes_saved_dispatch();
  saved_pattern_retest_sees_new_binding_only();
  status_zero_is_present_and_nonempty_in_choices();
  status_copy_survives_nested_shadow_and_later_commands();
  saved_case_projects_decimal_without_relabeling_current_status();
  typed_status_is_not_an_empty_source_span();
  input_progress_requires_corresponding_shift();
  ordered_input_cannot_skip_a_failed_record();
  tuple_membership_rejects_cross_products();
  repeated_input_obligations_require_distinct_occurrences();
  root_input_membership_uses_bank_not_replacement();
  indexed_length_respects_active_character_mode();
  positional_prefix_does_not_replace_inherited_value();
  root_case_retest_reads_updated_frame();
  root_arity_tracks_shift_and_exhaustion();
  root_loop_keeps_snapshot_when_shifted();
  root_replacements_do_not_escape_or_alias_function_arguments();
  bank_positionals_distinguish_zero_and_one_empty_argument();
  option_contract_distinguishes_local_flags_from_shopt_leaks();
  dynamic_scope_requires_a_real_local_owner();
  failed_setup_is_not_an_absent_or_successful_command();
  reopening_the_same_path_does_not_preserve_a_function_handle();
  prefix_can_stop_on_failure_but_cannot_skip_the_failed_item();
  ordered_sweep_rejects_repeated_equal_supplier_and_missing_tail();
  forwarding_does_not_normalize_repeated_or_empty_arguments();
  inherited_activation_is_not_the_same_shell();
  early_failure_is_not_erased_by_later_success();
  frame_forwarding_preserves_the_request_not_its_number();
  entry_origin_is_not_interchangeable_with_equal_text();
  descendant_accounting_stops_at_recursive_owner();
  one_call_cannot_compensate_for_another();
  entry_budget_counts_body_not_syntax();
  testing_an_outer_function_changes_nested_failure_discipline();
  remaining_fields_checked_before_pop();
  caller_constraint_does_not_skip_intermediate_frames();
  function_input_shape_uses_expanded_call_not_body();
  function_contract_observes_unmodified_completion();
  child_failglob_is_not_parent_expansion_failure();
  child_set_does_not_mutate_source_argument_storage();
  source_effect_survives_child_but_assignment_does_not();
  negation_wraps_compound_setup_and_guards();
  compound_actions_cover_zero_and_repeated_bodies();
  braces_restore_fds_even_on_return();
  brace_groups_do_not_fork_function_state();
  child_setup_precedes_body_and_does_not_escape();
  child_exit_is_a_result_not_a_parent_termination();
  negated_children_suppress_inner_errexit();
  preparation_survives_but_does_not_enter_child();
  scope_flow_does_not_confuse_siblings();
  child_profile_is_opt_in_and_lowers_entire_source();
  subshell_inventory_ignores_case_closers_and_quotes();
  child_scopes_follow_nesting_and_reentry();
  child_snapshot_preserves_parent_bindings();
  handler_credit_expires_before_the_caller_resumes();
  loop_status_uses_final_body_not_guard();
  selected_arms_forward_only_executed_commands();
  bare_return_preserves_only_the_current_result();
  returned_lookup_is_not_a_literal_success();
  implicit_results_distinguish_direct_from_forwarded();
  original_owner_key_is_not_the_current_positional();
  sibling_helpers_share_only_the_selected_scope();
  entry_vector_survives_replacement();
  live_function_must_still_own_authority();
  activation_lineage_tracks_real_parents();
  each_segment_needs_exactly_one_code_source();
  trusted_switch_cannot_vouch_for_unmarked_code();
  partial_or_split_marks_do_not_certify_an_entire_value();
  body_file_is_not_its_argument_label();
  grammar_selected_outputs_do_not_log_consumed_switches();
  forwarding_depends_on_both_final_endpoints();
  possible_diagnostics_cannot_establish_a_required_supplier();
  file_content_can_be_sensitive_when_the_filename_is_not();
  only_declared_reads_supply_diagnostic_content();
  file_sink_uses_final_route_not_last_open_spelling();
  helper_diagnostics_need_actual_child_channels();
  exported_values_can_reach_a_diagnostic_without_an_argument();
  diagnostics_follow_handle_identity_not_fd_spelling();
  data_policy_sees_the_first_attempted_open_only();
  environment_exposure_follows_the_real_exported_value();
  data_guard_requires_an_active_hard_boundary();
  code_position_resets_across_transfer_segments();
  attached_code_is_not_the_switch_spelling();
  code_option_values_follow_the_real_grammar();
  only_active_switches_are_control_sinks();
  role_scan_does_not_promote_consumed_delimiters();
  delegated_data_uses_child_coordinates();
  code_sinks_use_actual_fields_after_shift();
  equal_literal_cannot_inherit_a_secret_label();
  omitted_globs_do_not_mark_the_next_field();
  empty_origin_is_not_a_neighboring_nonempty_label();
  mark_lookup_separates_equal_bytes_and_partial_ranges();
  explicit_unset_creates_a_real_absence_witness();
  conditional_transfer_reaches_the_intended_loop();
  shift_defaults_do_not_consume_on_failure();
  conditional_open_preserves_failed_prefix_semantics();
  case_choice_is_not_recomputed_after_a_write();
  loop_choices_are_resolved_once_per_owner();
  choice_stores_restore_outer_values();
  quoted_choices_supply_only_the_reached_argument();
  nested_reference_syntax_keeps_parameter_boundaries();
  choice_decoder_excludes_effectful_or_composite_words();
  redirect_choice_uses_the_caller_not_the_fallback_spelling();
  assignment_selection_reads_the_old_destination();
  fallback_selection_cannot_borrow_a_glob();
  mixed_default_fields_preserve_vector_boundaries();
  inactive_unknown_fallback_is_not_an_obligation();
  unused_alternate_has_an_empty_not_missing_result();
  empty_value_and_literal_default_have_distinct_owners();
  positional_presence_respects_empty_and_missing();
  absence_uses_name_identity_not_spelling_position();
  complete_paths_report_intermediate_group_outcomes();
  shared_reads_do_not_erase_a_later_write_conflict();
  prelaunch_outputs_are_not_lost_on_setup_failure();
  pipeline_members_are_concurrent_even_on_raw_failure();
  failure_partition_requires_a_real_handler_per_group();
  recovery_payload_uses_the_original_stage_not_the_last_group();
  equal_bytes_from_a_tail_or_aggregate_are_not_stage_credit();
  constant_stages_constrain_every_declared_tuple();
  joint_tables_belong_to_one_source_owner();
  equal_stage_marginals_can_have_different_success_routes();
  stream_settings_do_not_bleed_across_siblings();
  collation_keys_are_actual_link_operands();
  only_declared_passthrough_relays_flow_classes();
  preview_reader_needs_a_cancellable_peer();
  supplier_is_required_not_merely_unforbidden();
  fetched_output_requires_a_real_reader_route();
  stderr_merges_and_extra_endpoints_have_distinct_witnesses();
  wire_proofs_require_both_standard_ends();
  rightmost_error_does_not_preserve_a_different_byte();
  masked_failure_is_checked_at_group_completion();
  a_late_option_change_cannot_authorize_an_earlier_pipe();
  stage_callbacks_are_not_a_sequential_proof();
  endpoint_masks_distinguish_closed_displaced_and_duplicated();
  case_stage_producer_is_not_the_pipeline_tail();
  function_local_options_do_not_change_caller_pipefail();
  stage_count_and_tail_dispatch_follow_actual_width();
  direct_stage_cases_refuse_stale_arrays();
  option_guards_observe_reached_pipefail_writes();
  pipefail_can_change_between_two_groups();
  pipeline_syntax_is_opt_in_and_all_or_unknown();
  stage_group_owns_the_outer_connector();
  single_pipe_and_logical_or_are_distinct();
  relative_stage_selection_uses_the_group_width();
  case_can_inspect_a_hidden_stage_without_stale_reuse();
  pipefail_query_can_drive_short_circuiting();
  pipefail_is_read_at_each_reached_group();
  pipe_both_copies_the_final_stdout();
  setup_failure_is_a_stage_not_an_external_result();
  the_last_stage_inherits_the_list_context();
  tested_lists_consume_the_aggregate_status();
  stage_setup_cannot_leak_to_siblings_or_parent();
  pipeline_shape_must_have_only_independent_leaves();
  pipe_outcome_keeps_raw_and_exposed_status();
  pipe_alias_masks_follow_live_copies();
  each_link_has_two_ends_and_one_connection();
  rightmost_failure_is_not_the_largest_byte();
  append_obligation_cannot_be_vacuous();
  declared_outputs_cannot_reuse_protected_input();
  helper_close_set_is_local_to_delegation();
  open_budget_is_route_local_and_counts_attempts();
  setup_choices_do_not_mint_unreached_raw_results();
  descriptor_input_tracks_overwritten_truncations();
  input_history_sees_displaced_and_prelaunch_truncation();
  helper_input_cannot_be_inferred_from_the_parent();
  mapped_file_channel_tracks_actual_key_after_shift();
  different_descriptions_can_target_the_same_name();
  independent_open_is_not_a_duplicated_stream();
  worker_redirect_list_can_preserve_ambient_stdin();
  stdin_must_not_come_from_any_ambient_number();
  inherited_authority_follows_copies();
  channel_contracts_require_explicit_final_capabilities();
  redirection_can_invalidate_a_producer_before_launch();
  recovery_cannot_hide_a_failed_setup();
  append_authority_is_not_general_write_access();
  disjointness_includes_caller_redirections();
  workspace_reaches_function_and_failed_setup_opens();
  open_permissions_cover_displaced_destinations();
  async_redirection_failure_is_a_wait_result();
  leading_opens_preserve_command_coordinates();
  interleaved_actions_do_not_occupy_fields();
  builtin_opens_survive_without_child_requests();
  function_targets_use_the_outer_frame();
  ordered_suffixes_control_launch_and_recovery();
  joint_open_is_not_a_background_marker();
  descriptor_operands_are_not_filenames();
  file_actions_retain_access_and_exact_target();
  detached_numbers_are_arguments();
  overwritten_opens_remain_observable();
  worker_null_input_is_not_parent_stdin();
  failed_builtin_setup_never_credits_true();
  call_io_is_inherited_and_restored();
  failed_open_produces_status_without_a_request();
  external_setup_is_temporary();
  setup_budget_is_not_per_command();
  combined_output_is_a_single_open();
  first_setup_failure_suppresses_the_suffix();
  unknown_open_is_not_a_failed_command();
  targets_require_one_exact_scalar();
  reopening_the_same_path_is_not_a_copy();
  moves_revoke_one_number_not_the_description();
  copies_preserve_the_old_handle();
  descriptor_seed_is_a_capability_not_a_read();
  only_the_absence_partition_needs_a_handler();
  a_return_or_empty_arm_is_not_a_handler();
  fallthrough_spends_a_second_handler_slot();
  handler_payload_uses_dispatch_snapshot();
  a_compatible_subject_is_not_a_tested_arm();
  handler_scope_follows_the_selected_case();
  urgent_dispatch_does_not_authorize_normal_queue();
  helper_authority_is_not_the_wrapper_status();
  helper_outcomes_do_not_replace_wrapper_status();
  a_stale_equal_status_is_not_a_dispatch_edge();
  intervening_builtin_removes_direct_result_identity();
  lookup_cannot_authorize_a_later_iteration();
  lookup_in_a_sibling_does_not_authorize_creation();
  accepted_status_must_be_handled_before_overwrite();
  single_use_credit_requires_fresh_evidence();
  attempted_rewrite_removes_stale_credit();
  flow_history_is_per_worker_and_key();
  only_absent_lookup_may_create();
  dispatch_ranges_are_not_a_single_route_report();
  three_way_lookup_dispatch_is_exhaustive();
  domain_selection_is_not_a_sample();
  sparse_status_domain_round_trips();
  case_probe_budget_ignores_forced_entries();
  quoted_absence_is_a_real_empty_pattern();
  status_pattern_is_not_the_original_selector_status();
  retest_reads_shifted_positional_pattern();
  late_pattern_observes_writes_but_not_selector_changes();
  empty_case_value_needs_absence_evidence();
  arity_case_uses_the_current_positional_count();
  case_question_mark_uses_effective_locale();
  absent_positional_selects_empty_not_missing_branch();
  unquoted_selector_is_not_a_pathname_expansion();
  sourced_case_keeps_the_callers_scope();
  source_case_ownership_is_structural();
  case_selector_is_never_an_argv_list();
  case_headers_keep_their_own_boundaries();
  case_witness_is_dynamic_not_just_a_site();
  empty_arm_resets_result_but_not_incoming_status();
  retest_miss_preserves_prior_failure();
  forced_case_skips_an_incompatible_pattern();
  status_dispatch_sees_negation_after_raw_result();
  typed_case_has_one_selected_body();
  case_first_match_skips_nested_headers();
  case_alternatives_preserve_quoted_literals();
  all_status_selectors_keep_their_full_byte();
  case_subject_is_stable_across_reassignment();
  distinct_effect_budget_is_path_local();
  helper_retry_joins_the_direct_key_history();
  idempotent_forms_cannot_protect_an_unrelated_retry();
  retry_tokens_must_be_stable_and_nonempty();
  failed_attempts_still_count_on_each_route();
  body_balance_cannot_be_repaired_after_break();
  a_matching_key_cannot_pop_an_outer_frame();
  preparation_cannot_cross_the_back_edge();
  extra_event_after_the_list_is_not_owned();
  zero_pass_is_not_proof_of_participation();
  wrapped_events_use_their_own_key_and_raw_result();
  pass_success_and_attempts_are_independent();
  nested_events_can_be_scoped_to_the_outer_item();
  selected_key_must_match_the_entry_item();
  empty_pass_cannot_borrow_a_sibling_event();
  per_pass_attempt_caps_reset_between_items();
  guard_visits_are_not_phantom_iterations();
  item_identity_outlives_iterator_rebinding();
  empty_and_skipped_loops_are_distinct();
  shift_uses_full_runtime_count();
  dynamic_exit_is_not_ordinary_loop_completion();
  return_value_comes_from_the_selected_iteration();
  signed_status_uses_low_byte_and_rejects_overflow();
  test_negation_keeps_argument_error();
  bracket_filter_excludes_its_closing_word();
  predicate_filter_selects_a_specific_transfer();
  guard_values_are_decoded_at_each_iteration();
  numeric_test_error_is_neither_false_nor_true();
  binary_test_is_not_pattern_matching();
  predicate_arity_matters_after_expansion();
  source_loop_returns_last_guard_byte();
  loops_guard_shift_and_recheck_current_arguments();
  guarded_transfer_uses_one_back_edge();
  until_retains_non_boolean_guard_status();
  while_false_does_not_replace_body_status();
  transfer_depth_comes_from_live_binding();
  counted_break_and_continue_clamp_without_wrap();
  transfer_is_confined_to_its_lexical_owner();
  for_globs_transfer_individual_origins();
  nested_for_reads_outer_before_rebinding();
  sourced_list_snapshots_actual_arguments();
  for_list_admission_requires_the_profile();
  explicit_list_bounds_are_independent();
  outer_continue_skips_the_inner_and_outer_suffix();
  break_levels_leave_the_correct_successor();
  list_snapshot_is_not_the_function_vector();
  rooted_globs_use_the_real_worker_arguments();
  dot_filter_starts_after_the_directory();
  missing_listing_is_not_an_empty_directory();
  prefixed_entries_need_the_same_parent();
  source_inherits_the_exact_caller_trace();
  deferred_action_checks_the_exiting_filename();
  worker_failure_is_not_parent_expansion_failure();
  failed_replacement_does_not_run_a_handler();
  arity_comparison_uses_remaining_fields();
  loop_calls_may_rebind_the_current_item();
  loop_items_follow_the_original_expansion();
  scalar_copy_keeps_the_unmatched_origin();
  function_glob_expansion_precedes_call();
  nested_forwarding_keeps_omission_credit_local();
  set_glob_guard_binds_the_replaced_frame();
  typed_replacement_retires_stale_pattern_evidence();
  copied_vector_does_not_change_filename_roles();
  an_empty_vector_can_have_multiple_omissions();
  interval_projection_keeps_the_original_pattern();
  pattern_cannot_absorb_a_fixed_footer();
  glob_cannot_mint_its_own_delimiter();
  dash_path_is_not_ordinary_data_by_default();
  repeated_pattern_spends_the_field_budget_twice();
  pattern_limit_is_per_occurrence();
  a_required_pattern_cannot_be_forged_by_literal_output();
  helper_fallback_requires_the_child_contract();
  temporary_mode_changes_remain_observable();
  local_dash_restores_only_set_flags();
  named_noglob_control_uses_set_state();
  noglob_disables_even_failglob();
  quiet_option_tests_control_reachability();
  shopt_changes_are_not_lexical_defaults();
  multi_option_test_has_real_failure_status();
  typed_mode_write_is_worker_local();
  nullglob_needs_empty_safe_actual_form();
  a_quoted_star_is_not_a_fallback();
  public_globs_use_bank_values_not_host_files();
  pathname_admission_rejects_mixed_expansion();
  failed_glob_is_not_a_nonzero_tool();
  typed_globs_reach_the_existing_model();
  omissions_preserve_boundaries_inside_a_vector();
  fallback_spelling_is_not_a_real_match();
  failglob_precedes_nullglob_without_a_launch();
  dot_prefix_is_not_a_bracket_member();
  component_match_uses_full_subject();
  directory_requires_exact_sorted_names();
  tls_requires_peer_and_name_on_effective_routes();
  settings_cost_never_truncates_to_success();
  short_index_is_scoped_and_demand_driven();
  profile_selected_by_actual_destination();
  effective_mode_may_activate_the_requirement();
  segment_reset_preserves_only_global_options();
  later_segments_do_not_repair_a_failure();
  closed_profile_alternatives();
  alternative_profiles_prove_only_common_axes();
  local_export_has_a_dynamic_extent();
  unset_removes_both_value_and_export_credit();
  command_prefix_wins_only_at_its_own_launch();
  typed_environment_prefix_does_not_touch_parent();
  helper_environment_is_not_implicit();
  environment_selector_is_not_a_direct_setting();
  empty_mode_need_not_be_absent();
  effective_settings_read_the_live_export();
  export_assignment_uses_expanded_rhs();
  export_lists_affect_only_reached_bindings();
  local_attribute_changes_unwind_with_the_frame();
  an_exported_declaration_is_not_an_empty_string();
  launch_environment_reads_dynamic_bindings();
  inherited_values_feed_the_same_argument_store();
  entry_projection_rejects_duplicate_and_special_names();
  export_attribute_belongs_to_the_destination();
  helper_settings_do_not_borrow_wrapper_defaults();
  cluster_values_are_not_reparsed_as_switches();
  cluster_order_changes_effective_settings();
  conflict_policy_sees_aliases();
  first_write_is_not_a_global_freeze();
  replacing_a_profile_removes_prior_unknowns();
  fixed_footer_cannot_complete_a_dangling_option();
  operand_boundary_respects_consumed_payloads();
  terminators_belong_to_the_current_parse_role();
  optional_argument_never_swallows_next_switch();
  attached_values_need_an_exact_boundary();
  config_is_not_an_explicit_flag();
  consumed_option_text_is_data();
  switches_follow_occurrence_order();
  profile_field_uses_actual_vector();
  configuration_precedence_is_not_whole_record_replacement();
  settings_need_a_declared_effective_state();
  unseen_profile_cannot_inherit_defaults();
  unresolved_settings_are_not_authorization();
  layer_order_is_per_axis();
  setting_updates_preserve_other_axes();
  per_pair_grants_cover_transitive_targets();
  relative_helper_targets_require_child_context();
  worker_helper_uses_parent_workspace_and_lifetime();
  helper_grants_do_not_leak_between_actors();
  helper_pairs_cannot_cross_grant();
  wrappers_cannot_supply_helper_identity();
  helper_view_preserves_empty_and_spaced_fields();
  walk_writes_conflict_only_until_join();
  traversal_cannot_cross_the_owner_boundary();
  contained_start_does_not_prove_contained_walk();
  traversal_cannot_borrow_a_nearby_closure();
  single_file_grant_does_not_authorize_descendants();
  grants_must_cover_all_operations_on_a_field();
  workspace_covers_read_and_mutation_roles();
  access_roles_require_complete_consistent_forms();
  relative_command_never_searches_path();
  fixed_builtin_is_not_an_executable();
  function_grants_bind_definitions_not_launch_names();
  command_bypass_resolves_a_shadowed_tool();
  local_path_scopes_nested_calls();
  temporary_path_wins_for_one_external();
  typed_override_is_not_an_operand();
  path_writes_follow_branches_and_sources();
  typed_path_changes_do_not_escape_workers();
  approved_tools_need_the_resolved_identity();
  same_argv_can_have_distinct_executable_contracts();
  unproved_search_never_reaches_a_model();
  path_lookup_requires_the_entire_prefix();
  executable_miss_is_not_an_unknown_slot();
  source_trap_keeps_early_payload();
  source_set_replaces_only_the_effective_frame();
  source_without_arguments_shifts_function();
  source_local_expires_at_function_exit();
  shift_in_source_does_not_consume_function_args();
  source_for_uses_argument_frame();
  source_branches_retain_correlated_status();
  approved_source_bytes_drive_subsequent_policy();
  version_grants_do_not_cross_pair();
  only_reached_bindings_receive_sites();
  nested_includes_restore_source_positionals();
  include_arguments_do_not_rebind_caller();
  included_return_and_exit_are_different();
  included_assignment_persists();
  bank_bodies_do_not_fall_through();
  bank_bounds_and_version_consistency();
  read_binding_needs_exact_evidence();
  workspace_belongs_to_the_launch_not_the_callee();
  overlapping_workers_need_disjoint_complete_writes();
  write_index_reuses_joined_keys_not_live_ones();
  relative_and_absolute_write_keys_share_identity();
  only_canonical_file_spelling_supplies_identity();
  actual_write_slots_must_exist_and_agree();
  unjoined_is_distinct_from_blocked();
  forced_wait_uses_the_same_ownership_boundary();
  fixed_writer_replacement_retires_only_the_destination();
  named_descriptor_duplicates_need_their_own_close();
  only_closure_before_the_join_releases_the_reader();
  writer_role_is_exact_and_name_bound();
  drain_owner_rejects_trailing_or_nested_requests();
  drain_contract_cannot_be_borrowed_by_regular_requests();
  only_released_drain_supplies_raw_wait_byte();
  no_request_after_a_blocked_barrier();
  writer_blocks_only_waits_selecting_its_reader();
  named_drain_pid_is_not_the_latest_other_launch();
  closing_the_original_leaves_duplicated_writers();
  descriptor_spellings_are_not_descriptor_duplicates();
  submitted_key_and_action_status_are_independent();
  explicit_exit_sees_the_exiting_function();
  deferred_action_uses_ordinary_post_unwind_scope();
  action_raw_failure_does_not_replace_a_normal_exit_unconditionally();
  only_the_final_reached_exit_disposition_runs();
  receipt_policy_checks_registration_time_not_value_equality();
  only_reached_registrations_schedule_one_request();
  typed_exit_dispatch_does_not_replace_script_status();
  registered_value_is_a_snapshot_not_a_live_slot();
  action_decoder_preserves_two_expansion_times();
  byte_cap_is_not_a_character_cap();
  locale_guard_qualifies_actual_request_count();
  locale_setup_is_explicit_and_scoped();
  multibyte_assignment_is_one_exact_field();
  effective_locale_is_scope_sensitive();
  all_queries_share_entry_character_contract();
  length_guard_preserves_raw_and_errexit();
  length_agreement_is_relation_specific();
  local_source_changes_dynamic_not_caller_storage();
  local_unwind_preserves_interleaved_global_writes();
  actual_scalar_overwrites_and_unresolved_reads();
  zero_trip_preserves_previous_iterator();
  worker_state_keeps_parent_bytes_after_return();
  scalar_copy_retains_incoming_binding_and_assignment_zero();
  named_fields_compose_with_vector_roles();
  written_bytes_are_not_child_ownership();
  only_complete_routes_supply_normal_and_exit_sets();
  set_replacement_does_not_mutate_iterator_snapshot();
  shifted_recursion_keeps_entry_and_restore_separate();
  negated_activation_observes_the_raw_request();
  sibling_workers_cannot_spend_each_others_credits();
  explicit_release_is_keyed_and_status_sensitive();
  concurrent_function_lock_order_uses_actual_arguments();
  order_cycles_cannot_borrow_a_joined_worker();
  only_success_creates_a_held_lock();
  unjoined_worker_witness_is_the_parent_site();
  selected_peak_counts_unjoined_submissions();
  actual_join_and_unknown_or_overwritten_handle();
  background_and_wait_require_explicit_premises();
  join_observes_child_failure_and_frees_a_slot();
  aborted_child_does_not_abort_parent();
  joins_consume_ownership_not_success();
  saved_handles_are_values_not_live_names();
  completion_is_not_a_join();
  all_reached_failure_routes_not_a_body_cache();
  keyed_preparation_cannot_be_borrowed_or_spent_twice();
  errexit_contract_checks_actual_activation();
  failed_restore_can_be_retried_without_underflow();
  recursive_restore_uses_the_caller_key();
  contracts_require_the_actual_invocation();
  failed_exempt_prefix_is_not_a_second_failure();
  public_admission_is_all_or_unknown();
  failure_prevents_only_the_linked_activation();
  two_source_loops_do_not_inherit_the_last_binding();
  recursive_source_retains_pop_arguments();
  builtins_never_acquire_external_outcomes();
  source_links_forward_calls_and_rejects_bad_suffix();
  only_complete_declaration_prefixes();
  tokenized_connector_ownership();
  slice_role_not_default_operator();
  whole_operands_reject_partial_evaluation();
  tested_call_does_not_suppress_then_branch();
  implicit_for_takes_snapshot_and_last_completed_status();
  recursive_base_stops_before_missing_argument();
  return_unwinds_one_frame_not_the_parent();
  nested_calls_get_their_own_frames();
  only_reached_requests_get_status();
  canonical_call_fields_do_not_reparse_values();
  tested_context_and_skipped_suffix_are_distinct();
  same_definition_requires_actual_descent();
  mixed_expansion_keeps_empty_members();
  positional_windows_preserve_field_identity();
  return 0;
}
