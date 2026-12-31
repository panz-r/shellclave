#include "sg_records.h"
#include "shell_records.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define SPAN(s) ((shell_record_bytes_t){s, sizeof(s) - 1u})
#define CHECK(x)                                                               \
  do {                                                                         \
    if (!(x)) {                                                                \
      fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x);                  \
      exit(1);                                                                 \
    }                                                                          \
  } while (0)
static void physical_extent_inventory(void) {
  shell_record_domain_t d;
  CHECK(shell_record_domain((shell_record_bytes_t){0}, '\n', &d) ==
            SHELL_RECORD_OK &&
        !d.count);
  CHECK(shell_record_domain((shell_record_bytes_t){"a\n\nb", 4}, '\n', &d) ==
            SHELL_RECORD_OK &&
        d.count == 3 && d.end[0] == 2 && d.end[1] == 3 && d.end[2] == 4 &&
        d.partial);
  CHECK(shell_record_domain((shell_record_bytes_t){"a\0b\0", 4}, 0, &d) ==
            SHELL_RECORD_OK &&
        d.count == 2 && !d.partial);
  char excess[SHELL_RECORD_LIMIT + 1] = {0};
  CHECK(shell_record_domain((shell_record_bytes_t){excess, sizeof excess}, 0,
                            &d) == SHELL_RECORD_LIMITED &&
        d.count == 2);
}

static void stable_open_aliases(void) {
  shell_record_table_t t = {0};
  shell_record_bytes_t b = {"a", 1};
  CHECK(shell_record_open(&t, 0, b) == SHELL_RECORD_OK &&
        shell_record_duplicate(&t, 3, 0, false) == SHELL_RECORD_OK);
  CHECK(shell_record_open(&t, 0, b) == SHELL_RECORD_OK && t.fd[0] != t.fd[3]);
  CHECK(shell_record_duplicate(&t, 4, 3, true) == SHELL_RECORD_OK && !t.fd[3] &&
        t.fd[4] == 1);
  CHECK(shell_record_duplicate(&t, 4, 3, false) == SHELL_RECORD_UNKNOWN &&
        t.fd[4] == 1);
  CHECK(shell_record_close(&t, 4) == SHELL_RECORD_OK && t.fd[0] == 2);
  while (t.count < SHELL_RECORD_OPENS)
    CHECK(shell_record_open(&t, 5, b) == SHELL_RECORD_OK);
  CHECK(shell_record_open(&t, 0, b) == SHELL_RECORD_LIMITED && t.fd[0] == 2);
}

static void failed_read_commits_assignment(void) {
  shell_record_table_t t = {0};
  shell_record_bytes_t b = {"A\nB", 3};
  shell_record_read_t r;
  CHECK(shell_record_open(&t, 0, b) == SHELL_RECORD_OK &&
        shell_record_duplicate(&t, 3, 0, false) == SHELL_RECORD_OK);
  CHECK(shell_record_open(&t, 4, b) == SHELL_RECORD_OK);
  CHECK(shell_record_read(&t, 3, '\n', &r) == SHELL_RECORD_OK && !r.status &&
        r.end == 2);
  CHECK(shell_record_read(&t, 0, '\n', &r) == SHELL_RECORD_OK &&
        r.status == 1 && r.begin == 2 && r.end == 3 &&
        r.assigned.fields[0].length == 1 && r.assigned.bytes[0] == 'B');
  CHECK(shell_record_read(&t, 3, '\n', &r) == SHELL_RECORD_OK &&
        r.status == 1 && r.begin == r.end && !r.assigned.fields[0].length);
  CHECK(shell_record_read(&t, 4, '\n', &r) == SHELL_RECORD_OK &&
        r.identity == 2 && r.assigned.bytes[0] == 'A');
  char big[SHELL_DEP_READ_LITERAL_BYTES + 1];
  memset(big, 'x', sizeof big);
  CHECK(shell_record_open(&t, 7, (shell_record_bytes_t){big, sizeof big}) ==
        SHELL_RECORD_OK);
  CHECK(shell_record_read(&t, 7, '\n', &r) != SHELL_RECORD_OK &&
        !t.opens[2].offset && r.identity == 2);
}

static void escaped_ifs_and_partial_remainder(void) {
  const char input[] = "a\\:b:c:d\nx:y";
  shell_record_table_t t = {0};
  shell_record_read_t r;
  shell_record_reader_t reader = {
      .delimiter = '\n', .target_count = 2, .ifs = {":", 1}};
  CHECK(shell_record_open(&t, 0,
                          (shell_record_bytes_t){input, sizeof input - 1}) ==
        SHELL_RECORD_OK);
  CHECK(shell_record_assign(&t, 0, &reader, &r) == SHELL_RECORD_OK &&
        !r.status && r.assigned.count == 2);
  CHECK(r.assigned.fields[0].length == 3 &&
        !memcmp(r.assigned.bytes, "a:b", 3));
  CHECK(r.assigned.fields[1].length == 3 &&
        !memcmp(r.assigned.bytes + r.assigned.fields[1].offset, "c:d", 3));
  CHECK(shell_record_assign(&t, 0, &reader, &r) == SHELL_RECORD_OK &&
        r.status == 1 && r.assigned.fields[1].length == 1);
  CHECK(shell_record_open(&t, 0, (shell_record_bytes_t){" a b \n", 6}) ==
        SHELL_RECORD_OK);
  reader = (shell_record_reader_t){
      .raw = true, .ifs = {" \t\n", 3}, .target_count = 1, .delimiter = '\n'};
  CHECK(shell_record_assign(&t, 0, &reader, &r) == SHELL_RECORD_OK &&
        r.assigned.fields[0].length == 3 && r.assigned.fields[0].offset == 1);
}

static void character_budget_is_not_byte_budget(void) {
  const char data[] = "\xc3\xa9\nA";
  shell_record_table_t t = {0};
  shell_record_read_t r;
  shell_record_reader_t q = {.delimiter = '\n',
                             .character_mode = SHELL_DEP_ENTRY_CHARACTERS_UTF8,
                             .target_count = 1,
                             .ifs = {" \t\n", 3},
                             .raw = true,
                             .counted = true,
                             .count = 1};
  CHECK(
      shell_record_open(&t, 0, (shell_record_bytes_t){data, sizeof data - 1}) ==
      SHELL_RECORD_OK);
  CHECK(shell_record_assign(&t, 0, &q, &r) == SHELL_RECORD_OK && r.end == 2 &&
        !r.status && r.assigned.fields[0].length == 2);
  q.count = 0;
  CHECK(shell_record_assign(&t, 0, &q, &r) == SHELL_RECORD_OK &&
        r.begin == r.end && !r.status);
  q.count = 3;
  q.exact = true;
  CHECK(shell_record_assign(&t, 0, &q, &r) == SHELL_RECORD_OK && r.status &&
        r.end == 4 && r.assigned.fields[0].length == 2 &&
        !memcmp(r.assigned.bytes, "\nA", 2));
  q.character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX;
  q.count = 1;
  CHECK(
      shell_record_open(&t, 0, (shell_record_bytes_t){data, sizeof data - 1}) ==
      SHELL_RECORD_OK);
  CHECK(shell_record_assign(&t, 0, &q, &r) == SHELL_RECORD_OK && r.end == 1 &&
        r.assigned.fields[0].length == 1);
  q.counted = false;
  CHECK(shell_record_assign(&t, 0, &q, &r) == SHELL_RECORD_UNKNOWN &&
        t.opens[1].offset == 1);
}

static void recovery_uses_selected_destination(void) {
  shell_record_table_t t = {0};
  shell_record_read_t r;
  shell_record_branch_t b;
  shell_record_reader_t q = {
      .delimiter = '\n', .raw = true, .target_count = 2, .ifs = {":", 1}};
  CHECK(shell_record_open(&t, 0, (shell_record_bytes_t){"\n:a", 3}) ==
        SHELL_RECORD_OK);
  shell_record_guard_t g = {.recover = true, .field = 1};
  CHECK(shell_record_assign(&t, 0, &q, &r) == SHELL_RECORD_OK &&
        shell_record_branch(&r, g, &b) == SHELL_RECORD_OK && !b.tested &&
        b.enter);
  CHECK(shell_record_assign(&t, 0, &q, &r) == SHELL_RECORD_OK &&
        shell_record_branch(&r, g, &b) == SHELL_RECORD_OK && b.tested &&
        b.enter && !b.status && r.status == 1);
  CHECK(shell_record_branch(&r, (shell_record_guard_t){.recover = true}, &b) ==
            SHELL_RECORD_OK &&
        !b.enter);
  CHECK(shell_record_branch(&r, (shell_record_guard_t){0}, &b) ==
            SHELL_RECORD_OK &&
        !b.enter && !b.tested);
  CHECK(shell_record_assign(&t, 0, &q, &r) == SHELL_RECORD_OK &&
        shell_record_branch(&r, g, &b) == SHELL_RECORD_OK && b.tested &&
        !b.enter);
}

static void snapshot_route_before_rebinding(void) {
  shell_record_table_t t = {0};
  shell_record_route_t r;
  CHECK(shell_record_open(&t, 0, (shell_record_bytes_t){"abc", 3}) ==
        SHELL_RECORD_OK);
  shell_record_redirect_t a[] = {
      {.kind = SHELL_RECORD_DUP, .dst = 3, .src = 0},
      {.kind = SHELL_RECORD_FRESH, .dst = 0, .input = {"abc", 3}},
      {.kind = SHELL_RECORD_MOVE, .dst = 0, .src = 3}};
  CHECK(shell_record_route(&t, 0, a, 2, &r) == SHELL_RECORD_OK && !r.identity &&
        r.input.length == 3);
  CHECK(shell_record_route(&t, 0, a, 3, &r) == SHELL_RECORD_OK &&
        r.identity == 1);
  CHECK(shell_record_route(&t, 3, a, 3, &r) == SHELL_RECORD_UNKNOWN &&
        t.fd[0] == 1 && !t.fd[3]);
  a[1].kind = SHELL_RECORD_CLOSE;
  CHECK(shell_record_route(&t, 0, a, 2, &r) == SHELL_RECORD_UNKNOWN &&
        shell_record_route(&t, 0, a, 3, &r) == SHELL_RECORD_OK);
}

static void external_read_shares_only_the_original_open(void) {
  shell_record_table_t t = {0};
  shell_record_read_t r;
  shell_record_bytes_t b = {"A\nB\nC", 5};
  CHECK(shell_record_open(&t, 0, b) == SHELL_RECORD_OK &&
        shell_record_read(&t, 0, '\n', &r) == SHELL_RECORD_OK);
  shell_record_redirect_t a = {.kind = SHELL_RECORD_FRESH, .input = b};
  shell_record_consumption_t e;
  CHECK(shell_record_consume(&t, 0, &a, 1, '\n', 1, &e) == SHELL_RECORD_OK &&
        !e.identity && e.end == 2 && t.opens[0].offset == 2);
  a = (shell_record_redirect_t){.kind = SHELL_RECORD_DUP};
  CHECK(shell_record_consume(&t, 0, &a, 1, '\n', 1, &e) == SHELL_RECORD_OK &&
        e.identity == 1 && e.begin == 2 && e.end == 4);
  CHECK(shell_record_read(&t, 0, '\n', &r) == SHELL_RECORD_OK && r.status &&
        r.assigned.bytes[0] == 'C');
  CHECK(shell_record_consume(&t, 0, NULL, 0, '\n', 1, &e) == SHELL_RECORD_OK &&
        e.short_input && !e.records);
  CHECK(shell_record_consume(
            &t, 0,
            &(shell_record_redirect_t){.kind = SHELL_RECORD_FRESH, .input = b},
            1, '\n', 4, &e) == SHELL_RECORD_OK &&
        e.records == 3 && e.short_input && e.partial);
}

static void suffix_is_not_a_complete_record(void) {
  shell_record_table_t t = {0};
  shell_record_bytes_t input = {"aa\nbb\nc", 7};
  shell_record_domain_t d;
  shell_record_read_t r;
  shell_record_consumption_t e;
  unsigned key;
  CHECK(shell_record_domain(input, '\n', &d) == SHELL_RECORD_OK &&
        shell_record_open(&t, 0, input) == SHELL_RECORD_OK);
  CHECK(shell_record_consume_bytes(&t, 0, NULL, 0, 1, &e) == SHELL_RECORD_OK &&
        e.end == 1);
  CHECK(shell_record_read(&t, 0, '\n', &r) == SHELL_RECORD_OK &&
        !shell_record_identify(&d, r.begin, r.end, &key));
  CHECK(shell_record_read(&t, 0, '\n', &r) == SHELL_RECORD_OK &&
        shell_record_identify(&d, r.begin, r.end, &key) && key == 1);
  CHECK(shell_record_consume_bytes(&t, 0, NULL, 0, SIZE_MAX, &e) ==
            SHELL_RECORD_OK &&
        e.short_input && shell_record_identify(&d, e.begin, e.end, &key) &&
        key == 2);
  CHECK(!shell_record_identify(&d, 0, 6, &key) &&
        !shell_record_identify(&d, 7, 7, &key));
}

static shell_record_status_t observe_body(unsigned n,
                                          const shell_record_read_t *r,
                                          const shell_record_branch_t *b,
                                          shell_record_effect_t *effect,
                                          void *context) {
  unsigned *seen = context;
  CHECK(n == *seen && b->enter && (!r->status || b->tested));
  ++*seen;
  if (n == 1)
    effect->result = (shell_record_result_t){true, 17};
  return SHELL_RECORD_OK;
}
static void loop_status_is_not_the_final_failed_guard(void) {
  shell_record_table_t t = {0};
  shell_record_loop_t l = {.reader = {.delimiter = '\n', .raw = true}};
  shell_record_summary_t s;
  unsigned n = 0;
  CHECK(shell_record_open(&t, 0, (shell_record_bytes_t){"a\nb", 3}) ==
        SHELL_RECORD_OK);
  CHECK(shell_record_walk(&t, &l, observe_body, &n, &s) == SHELL_RECORD_OK &&
        n == 1 && s.guards == 2 && !s.result.known &&
        s.last.assigned.bytes[0] == 'b');
  n = 0;
  l.guard.recover = true;
  CHECK(shell_record_open(&t, 0, (shell_record_bytes_t){"a\nb", 3}) ==
        SHELL_RECORD_OK);
  CHECK(shell_record_walk(&t, &l, observe_body, &n, &s) == SHELL_RECORD_OK &&
        n == 2 && s.guards == 3 && s.result.known && s.result.byte == 17 &&
        s.last.status && s.last.begin == s.last.end);
  n = 0;
  CHECK(shell_record_walk(&t, &l, observe_body, &n, &s) == SHELL_RECORD_OK &&
        !n && s.result.known && !s.result.byte);
}

static shell_record_status_t fixed_body(unsigned n,
                                        const shell_record_read_t *r,
                                        const shell_record_branch_t *b,
                                        shell_record_effect_t *effect,
                                        void *context) {
  (void)n;
  (void)r;
  (void)b;
  *effect = *(const shell_record_effect_t *)context;
  return SHELL_RECORD_OK;
}
static void worker_and_guard_interleave_actual_offsets(void) {
  shell_record_table_t t = {0};
  shell_record_summary_t s;
  shell_record_loop_t l = {.reader = {.raw = true, .delimiter = '\n'}};
  shell_record_effect_t e = {
      .mode = SHELL_RECORD_TAKE_RECORDS, .demand = 1, .delimiter = '\n'};
  shell_record_bytes_t b = {"a\nb\nc\n", 6};
  CHECK(shell_record_open(&t, 0, b) == SHELL_RECORD_OK);
  CHECK(shell_record_walk(&t, &l, fixed_body, &e, &s) == SHELL_RECORD_OK &&
        s.iterations == 2 && s.shared_bytes == 2 && s.short_reads == 1);
  CHECK(shell_record_open(&t, 0, b) == SHELL_RECORD_OK);
  shell_record_redirect_t a = {.kind = SHELL_RECORD_DUP, .src = 7};
  e.actions = &a;
  e.action_count = 1;
  CHECK(shell_record_walk(&t, &l, fixed_body, &e, &s) == SHELL_RECORD_UNKNOWN &&
        !t.opens[1].offset);
  a.kind = SHELL_RECORD_FRESH;
  a.input = b;
  CHECK(shell_record_walk(&t, &l, fixed_body, &e, &s) == SHELL_RECORD_OK &&
        s.iterations == 3 && s.private_bytes == 6 && !s.shared_bytes &&
        t.count == 2);
}

static void transfer_owns_the_last_record(void) {
  shell_record_table_t t = {0};
  shell_record_summary_t s;
  shell_record_loop_t l = {.reader = {.raw = true, .delimiter = '\n'}};
  shell_record_effect_t e = {.transfer = SHELL_RECORD_BREAK,
                             .result = {true, 9}};
  CHECK(shell_record_open(&t, 0, (shell_record_bytes_t){"a\nb\nc\n", 6}) ==
        SHELL_RECORD_OK);
  CHECK(shell_record_walk(&t, &l, fixed_body, &e, &s) == SHELL_RECORD_OK &&
        s.exit == SHELL_RECORD_BREAK && s.guards == 1 &&
        t.opens[0].offset == 2 && s.result.known && !s.result.byte);
  e.transfer = SHELL_RECORD_RETURN;
  CHECK(shell_record_walk(&t, &l, fixed_body, &e, &s) == SHELL_RECORD_OK &&
        s.exit == SHELL_RECORD_RETURN && s.result.byte == 9 &&
        s.last.assigned.bytes[0] == 'b');
  e.transfer = SHELL_RECORD_CONTINUE;
  CHECK(shell_record_walk(&t, &l, fixed_body, &e, &s) == SHELL_RECORD_OK &&
        s.exit == SHELL_RECORD_NEXT && !s.result.byte && s.guards == 2);
  l.reader.counted = true;
  CHECK(shell_record_walk(&t, &l, fixed_body, &e, &s) == SHELL_RECORD_UNKNOWN);
  e.transfer = SHELL_RECORD_BREAK;
  CHECK(shell_record_walk(&t, &l, fixed_body, &e, &s) == SHELL_RECORD_OK &&
        s.exit == SHELL_RECORD_BREAK);
}

static void coverage_uses_original_offsets(void) {
  shell_record_table_t t = {0};
  shell_record_coverage_t c;
  shell_record_loop_t l = {.reader = {.raw = true, .delimiter = '\n'}};
  shell_record_effect_t e = {
      .mode = SHELL_RECORD_TAKE_RECORDS, .demand = 1, .delimiter = '\n'};
  CHECK(shell_record_open(&t, 0, (shell_record_bytes_t){"q\nq\nq", 5}) ==
        SHELL_RECORD_OK);
  CHECK(shell_record_cover(&t, &l, '\n', fixed_body, &e, &c) ==
            SHELL_RECORD_OK &&
        c.visited == 1 && c.missing == 6 && c.partial);
  e.mode = SHELL_RECORD_PASSIVE;
  l.guard.recover = true;
  CHECK(shell_record_open(&t, 0, (shell_record_bytes_t){"q\nq\nq", 5}) ==
        SHELL_RECORD_OK);
  CHECK(shell_record_cover(&t, &l, '\n', fixed_body, &e, &c) ==
            SHELL_RECORD_OK &&
        c.visited == 7 && !c.missing);
  char full[64];
  memset(full, '\n', sizeof full);
  CHECK(shell_record_open(&t, 0, (shell_record_bytes_t){full, sizeof full}) ==
        SHELL_RECORD_OK);
  CHECK(shell_record_cover(&t, &l, '\n', fixed_body, &e, &c) ==
            SHELL_RECORD_OK &&
        c.visited == UINT64_MAX && !c.missing && c.summary.guards == 65);
  CHECK(shell_record_open(&t, 0, (shell_record_bytes_t){"a\\\nb\n", 5}) ==
        SHELL_RECORD_OK);
  l.reader.raw = false;
  CHECK(shell_record_cover(&t, &l, '\n', fixed_body, &e, &c) ==
            SHELL_RECORD_OK &&
        c.unaligned == 1 && c.missing == 3);
}

static void missing_witness_distinguishes_terminal_failure(void) {
  shell_record_bytes_t input = {"aa\nb", 4};
  shell_record_domain_t d;
  shell_record_table_t t = {0};
  shell_record_loop_t l = {.reader = {.raw = true, .delimiter = '\n'}};
  shell_record_coverage_t c;
  shell_record_effect_t e = {0};
  CHECK(shell_record_domain(input, '\n', &d) == SHELL_RECORD_OK &&
        shell_record_open(&t, 0, input) == SHELL_RECORD_OK);
  CHECK(shell_record_cover(&t, &l, '\n', fixed_body, &e, &c) ==
        SHELL_RECORD_OK);
  shell_record_witness_t w = shell_record_first_gap(&d, &c);
  CHECK(w.kind == SHELL_RECORD_STOPPED_GUARD && w.index == 1 &&
        w.unterminated && w.begin == 3 && w.end == 4);
  CHECK(shell_record_open(&t, 0, input) == SHELL_RECORD_OK);
  l.reader.counted = true;
  l.reader.count = 1;
  CHECK(shell_record_cover(&t, &l, '\n', fixed_body, &e, &c) ==
            SHELL_RECORD_OK &&
        shell_record_first_gap(&d, &c).kind == SHELL_RECORD_PARTIAL_OVERLAP);
}

static void one_while_owner_not_a_script_prefix(void) {
  shell_record_frame_t f;
  const char s[] = "  while read -r job; do worker \"$job\" <&0; done <queue\n";
  CHECK(shell_record_frame(s, sizeof s - 1, &f) == SHELL_RECORD_OK &&
        f.guard.length == 11 && !memcmp(f.guard.data, "read -r job", 11) &&
        f.tail.length == 6 && f.body.length == 17);
  const char *bad[] = {"prefix; while read x; do a; done <q",
                       "until read x; do a; done <q",
                       "while read x; do a; done | b",
                       "while read x; do while read y; do a; done; done <q",
                       "while read x; do a; done"};
  for (unsigned j = 0; j < sizeof bad / sizeof *bad; ++j)
    CHECK(shell_record_frame(bad[j], strlen(bad[j]), &f) != SHELL_RECORD_OK);
}

static void only_uniquely_certified_spellings_bind(void) {
  shell_record_file_t files[] = {{SPAN("q"), SPAN("a\n")},
                                 {SPAN("q"), SPAN("other")}};
  shell_record_redirect_t a;
  CHECK(shell_record_bind_file(SPAN("3< q"), files, 1, &a) == SHELL_RECORD_OK &&
        a.dst == 3 && a.input.length == 2);
  CHECK(shell_record_bind_file(SPAN("<q"), files, 2, &a) ==
        SHELL_RECORD_UNKNOWN);
  CHECK(shell_record_bind_file(SPAN("<./q"), files, 1, &a) ==
        SHELL_RECORD_UNKNOWN);
  CHECK(shell_record_bind_file(SPAN("<q; echo after"), files, 1, &a) ==
        SHELL_RECORD_UNKNOWN);
  CHECK(shell_record_bind_file(SPAN("<q &"), files, 1, &a) ==
        SHELL_RECORD_UNKNOWN);
  CHECK(shell_record_bind_file(SPAN("<$q"), files, 1, &a) ==
        SHELL_RECORD_UNKNOWN);
  CHECK(shell_record_bind_file(SPAN("<q"), NULL, 0, &a) ==
        SHELL_RECORD_UNKNOWN);
}

static void guard_binds_real_destination_and_entry_ifs(void) {
  shell_record_entry_t entry = {
      .ordinary_targets = true, .known_ifs = true, .ifs = SPAN(" \t\n")};
  shell_record_guard_plan_t p;
  CHECK(shell_record_guard_plan(SPAN("read -r job"), &entry, &p) ==
            SHELL_RECORD_OK &&
        p.loop.reader.raw && p.targets[0].length == 3 &&
        p.loop.reader.ifs.length == 3);
  CHECK(shell_record_guard_plan(SPAN("read job"), &entry, &p) ==
            SHELL_RECORD_OK &&
        !p.loop.reader.raw);
  CHECK(shell_record_guard_plan(SPAN("read -r IFS"), &entry, &p) ==
        SHELL_RECORD_UNKNOWN);
  CHECK(shell_record_guard_plan(SPAN("read -r x; y"), &entry, &p) ==
        SHELL_RECORD_UNKNOWN);
  CHECK(shell_record_guard_plan(SPAN("read -r x y"), &entry, &p) ==
            SHELL_RECORD_OK &&
        p.loop.reader.target_count == 2);
  CHECK(shell_record_guard_plan(SPAN("read -r x IFS"), &entry, &p) ==
        SHELL_RECORD_UNKNOWN);
  entry.known_ifs = false;
  CHECK(shell_record_guard_plan(SPAN("read job"), &entry, &p) ==
        SHELL_RECORD_UNKNOWN);
}

static void temporary_ifs_restores_external_context(void) {
  shell_record_entry_t e = {.ordinary_targets = true, .ifs = SPAN(" ")};
  shell_record_guard_plan_t p;
  CHECK(shell_record_guard_plan(SPAN("IFS= read -r item"), &e, &p) ==
            SHELL_RECORD_OK &&
        p.temporary_ifs && !p.loop.reader.ifs.length);
  CHECK(shell_record_guard_plan(SPAN("IFS=: read item"), &e, &p) ==
            SHELL_RECORD_OK &&
        p.loop.reader.ifs.length == 1 && p.loop.reader.ifs.data[0] == ':');
  CHECK(shell_record_guard_plan(SPAN("IFS=$x read item"), &e, &p) ==
        SHELL_RECORD_UNKNOWN);
  CHECK(shell_record_guard_plan(SPAN("'IFS=' read item"), &e, &p) ==
        SHELL_RECORD_UNKNOWN);
  CHECK(shell_record_guard_plan(SPAN("read item"), &e, &p) ==
        SHELL_RECORD_UNKNOWN);
  e.known_ifs = true;
  CHECK(shell_record_guard_plan(SPAN("read item"), &e, &p) == SHELL_RECORD_OK &&
        !p.temporary_ifs && p.loop.reader.ifs.data[0] == ' ');
}

static void recovery_requires_the_written_scalar(void) {
  shell_record_entry_t e = {.ordinary_targets = true};
  shell_record_guard_plan_t p;
  CHECK(shell_record_guard_plan(SPAN("IFS= read -r x || [[ -n $x ]]"), &e,
                                &p) == SHELL_RECORD_OK &&
        p.loop.guard.recover);
  CHECK(shell_record_guard_plan(SPAN("IFS= read x || [[ -n \"${x}\" ]]"), &e,
                                &p) == SHELL_RECORD_OK);
  CHECK(shell_record_guard_plan(SPAN("IFS= read x || [[ -n $y ]]"), &e, &p) ==
        SHELL_RECORD_UNKNOWN);
  CHECK(shell_record_guard_plan(SPAN("IFS= read x || [[ -n ${x:-b} ]]"), &e,
                                &p) == SHELL_RECORD_UNKNOWN);
  CHECK(shell_record_guard_plan(SPAN("IFS= read x || [[ -n $x ]] || :"), &e,
                                &p) == SHELL_RECORD_UNKNOWN);
}

static void command_field_must_be_whole_and_quoted(void) {
  shell_record_guard_plan_t p = {.targets = {SPAN("item")}};
  shell_record_command_t c;
  CHECK(shell_record_command(SPAN("worker \"$item\" <&0"), &p, &c) ==
            SHELL_RECORD_OK &&
        c.command.length == 6 && c.redirects.length == 3);
  CHECK(shell_record_command(SPAN("/bin/worker \"${item}\""), &p, &c) ==
            SHELL_RECORD_OK &&
        !c.redirects.length);
  CHECK(shell_record_command(SPAN("worker $item"), &p, &c) ==
        SHELL_RECORD_UNKNOWN);
  CHECK(shell_record_command(SPAN("worker \"$other\""), &p, &c) ==
        SHELL_RECORD_UNKNOWN);
  CHECK(shell_record_command(SPAN("worker \"$item\" extra"), &p, &c) ==
        SHELL_RECORD_UNKNOWN);
  CHECK(shell_record_command(SPAN("$worker \"$item\""), &p, &c) ==
        SHELL_RECORD_UNKNOWN);
}

static void redirect_list_rejects_partial_or_dynamic_roles(void) {
  shell_record_file_t f = {SPAN("input"), SPAN("a\n")};
  shell_record_redirects_t l;
  CHECK(shell_record_redirects(SPAN("3<&0 < input 0<&3-"), &f, 1, &l) ==
            SHELL_RECORD_OK &&
        l.count == 3 && l.actions[2].kind == SHELL_RECORD_MOVE);
  CHECK(shell_record_redirects(SPAN("<&0"), NULL, 0, &l) == SHELL_RECORD_OK &&
        l.count == 1 && l.actions[0].src == 0);
  CHECK(shell_record_redirects(SPAN("<&-"), NULL, 0, &l) == SHELL_RECORD_OK &&
        l.actions[0].kind == SHELL_RECORD_CLOSE);
  CHECK(shell_record_redirects(SPAN("<input <&$fd"), &f, 1, &l) ==
        SHELL_RECORD_UNKNOWN);
  CHECK(shell_record_redirects(SPAN("<input | more"), &f, 1, &l) ==
        SHELL_RECORD_UNKNOWN);
  CHECK(shell_record_redirects(SPAN("</dev/null"), &f, 1, &l) ==
        SHELL_RECORD_UNKNOWN);
}

static const char queue_source[] =
    "while read -r job; do worker \"$job\" </dev/null; done <queue";
static const char shared_source[] =
    "while read -r job; do worker \"$job\" <&0; done <queue";
static const char tail_source[] =
    "while IFS= read -r x || [[ -n $x ]]; do ingest \"$x\"; done <list";
static const char lost_source[] =
    "while IFS= read -r x; do ingest \"$x\"; done <list";
static shell_record_inputs_t queue_inputs(void) {
  static const shell_record_file_t files[] = {{{"queue", 5}, {"A\nB\n", 4}},
                                              {{"/dev/null", 9}, {NULL, 0}},
                                              {{"list", 4}, {"A\nB", 3}}};
  return (shell_record_inputs_t){
      .entry = {.ordinary_targets = true,
                .known_ifs = true,
                .ifs = SPAN(" \t\n"),
                .character_mode = SHELL_DEP_ENTRY_CHARACTERS_C_POSIX},
      .external = SPAN("worker"),
      .files = files,
      .file_count = 3};
}
static void only_complete_bound_programs_are_prepared(void) {
  shell_record_inputs_t in = queue_inputs();
  shell_record_program_t p;
  CHECK(shell_record_prepare(queue_source, strlen(queue_source), &in, &p) ==
            SHELL_RECORD_OK &&
        p.initial.opens[p.guard_open - 1u].input.length == 4 &&
        p.redirects.count == 1);
  CHECK(shell_record_prepare(shared_source, strlen(shared_source), &in, &p) ==
            SHELL_RECORD_OK &&
        p.redirects.actions[0].kind == SHELL_RECORD_DUP);
  CHECK(shell_record_prepare(tail_source, strlen(tail_source), &in, &p) ==
        SHELL_RECORD_UNKNOWN);
  in.external = SPAN("ingest");
  CHECK(shell_record_prepare(tail_source, strlen(tail_source), &in, &p) ==
            SHELL_RECORD_OK &&
        p.guard.loop.guard.recover);
  CHECK(shell_record_prepare(lost_source, strlen(lost_source), &in, &p) ==
            SHELL_RECORD_OK &&
        !p.guard.loop.guard.recover);
  const char *bad[] = {"while read x; do ingest \"$x\"; done <list && :",
                       "while read x; do ingest \"$x\" <&3; done <list",
                       "while read x; do ingest \"$x\"; done 3<list",
                       "while read x; do ingest \"$x\"; echo hi; done <list"};
  for (unsigned j = 0; j < sizeof bad / sizeof *bad; ++j)
    CHECK(shell_record_prepare(bad[j], strlen(bad[j]), &in, &p) !=
          SHELL_RECORD_OK);
}

static shell_record_status_t record_model(const shell_record_request_t *r,
                                          shell_record_contract_t *c,
                                          void *context) {
  CHECK(r->argument.length == 1 &&
        r->argument.data[0] == 'A' + (int)r->ordinal);
  *c = *(shell_record_contract_t *)context;
  if (r->read->status)
    CHECK(r->branch->tested && r->branch->enter);
  return SHELL_RECORD_OK;
}
static void real_requests_advance_the_loop_input(void) {
  shell_record_inputs_t in = queue_inputs();
  shell_record_program_t p;
  shell_record_coverage_t c;
  shell_record_contract_t m = {
      .mode = SHELL_RECORD_TAKE_RECORDS, .demand = 1, .delimiter = '\n'};
  CHECK(shell_record_prepare(queue_source, strlen(queue_source), &in, &p) ==
        SHELL_RECORD_OK);
  CHECK(shell_record_analyze(&p, '\n', record_model, &m, &c) ==
            SHELL_RECORD_OK &&
        c.summary.iterations == 2 && !c.missing && !c.summary.result.known &&
        c.summary.short_reads == 2);
  CHECK(shell_record_prepare(shared_source, strlen(shared_source), &in, &p) ==
        SHELL_RECORD_OK);
  CHECK(shell_record_analyze(&p, '\n', record_model, &m, &c) ==
            SHELL_RECORD_OK &&
        c.summary.iterations == 1 && c.missing == 2 &&
        c.summary.shared_bytes == 2);
  in.external = SPAN("ingest");
  m = (shell_record_contract_t){.result = {true, 23}};
  CHECK(shell_record_prepare(tail_source, strlen(tail_source), &in, &p) ==
        SHELL_RECORD_OK);
  CHECK(shell_record_analyze(&p, '\n', record_model, &m, &c) ==
            SHELL_RECORD_OK &&
        !c.missing && c.summary.result.byte == 23 && c.summary.guards == 3);
  CHECK(shell_record_prepare(lost_source, strlen(lost_source), &in, &p) ==
        SHELL_RECORD_OK);
  CHECK(shell_record_analyze(&p, '\n', record_model, &m, &c) ==
            SHELL_RECORD_OK &&
        c.missing == 2 && c.summary.last.assigned.bytes[0] == 'B');
}

static void canonical_argv_preserves_empty_and_punctuation(void) {
  shell_record_request_t r = {.command = SPAN("tool"),
                              .argument = SPAN("1:a, b")};
  char b[32] = {'x'};
  size_t n;
  CHECK(shell_record_netargv(&r, NULL, 0, &n) == SHELL_RECORD_LIMITED &&
        n == 16);
  CHECK(shell_record_netargv(&r, b, n - 1, &n) == SHELL_RECORD_LIMITED &&
        b[0] == 'x');
  CHECK(shell_record_netargv(&r, b, sizeof b, &n) == SHELL_RECORD_OK &&
        !memcmp(b, "4:tool,6:1:a, b,", 16));
  r.argument = (shell_record_bytes_t){0};
  CHECK(shell_record_netargv(&r, b, sizeof b, &n) == SHELL_RECORD_OK &&
        n == 10 && !memcmp(b, "4:tool,0:,", 10));
}

static st_policy_t *make_shape(const char *text) {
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
static void only_exact_trie_forms_supply_consumption(void) {
  st_policy_t *p = make_shape("worker A");
  sg_record_form_t f = {
      .shape = p, .contract = {.mode = SHELL_RECORD_TAKE_RECORDS, .demand = 1}};
  shell_record_request_t r = {.command = SPAN("worker"), .argument = SPAN("A")};
  shell_record_contract_t c;
  CHECK(sg_record_contract(&r, &f, &c) == SHELL_RECORD_OK && c.demand == 1);
  r.argument = SPAN("B");
  CHECK(sg_record_contract(&r, &f, &c) == SHELL_RECORD_UNKNOWN);
  r.argument = SPAN("A B");
  CHECK(sg_record_contract(&r, &f, &c) == SHELL_RECORD_UNKNOWN);
  r.command = SPAN("other");
  r.argument = SPAN("A");
  CHECK(sg_record_contract(&r, &f, &c) == SHELL_RECORD_UNKNOWN);
  st_policy_free(p);
}

static void effect_queue_consumption_and_tail_recovery(void) {
  st_policy_t *worker = make_shape("worker *"),
              *ingest = make_shape("ingest *");
  shell_record_inputs_t in = queue_inputs();
  sg_record_rule_t rule = {
      .id = 50,
      .delimiter = '\n',
      .form = {.shape = worker,
               .contract = {.mode = SHELL_RECORD_TAKE_RECORDS,
                            .demand = 1,
                            .delimiter = '\n'}}};
  sg_record_result_t r =
      sg_record_evaluate(queue_source, strlen(queue_source), &in, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.coverage.visited == 3);
  r = sg_record_evaluate(shared_source, strlen(shared_source), &in, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.rule_id == 50 &&
        r.coverage.missing == 2 && r.coverage.summary.iterations == 1);
  rule.id = 57;
  in.external = SPAN("ingest");
  CHECK(
      sg_record_evaluate(tail_source, strlen(tail_source), &in, &rule).status ==
      SG_EFFECT_UNKNOWN);
  rule.form = (sg_record_form_t){.shape = ingest};
  r = sg_record_evaluate(tail_source, strlen(tail_source), &in, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.coverage.visited == 3 &&
        r.coverage.summary.guards == 3);
  r = sg_record_evaluate(lost_source, strlen(lost_source), &in, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.rule_id == 57 &&
        r.coverage.missing == 2 && r.coverage.summary.last.status == 1 &&
        r.coverage.summary.last.assigned.bytes[0] == 'B');
  in.file_count = 0;
  CHECK(
      sg_record_evaluate(lost_source, strlen(lost_source), &in, &rule).status ==
      SG_EFFECT_UNKNOWN);
  st_policy_free(worker);
  st_policy_free(ingest);
}

static void overlapping_models_never_guess_a_cursor(void) {
  shell_record_inputs_t in = queue_inputs();
  st_policy_t *one = make_shape("worker A"), *any = make_shape("worker *");
  sg_record_form_t other = {.shape = one,
                            .contract = {.mode = SHELL_RECORD_TAKE_RECORDS,
                                         .demand = 1,
                                         .delimiter = '\n'}};
  sg_record_rule_t rule = {.id = 50,
                           .form = {.shape = any},
                           .delimiter = '\n',
                           .alternatives = &other,
                           .alternative_count = 1};
  CHECK(sg_record_evaluate(shared_source, strlen(shared_source), &in, &rule)
            .status == SG_EFFECT_UNKNOWN);
  rule.form.contract = other.contract;
  rule.form.contract.result = (shell_record_result_t){true, 0};
  sg_record_result_t r =
      sg_record_evaluate(shared_source, strlen(shared_source), &in, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && !r.coverage.summary.result.known);
  other.contract.result = (shell_record_result_t){true, 0};
  CHECK(sg_record_evaluate(shared_source, strlen(shared_source), &in, &rule)
            .coverage.summary.result.known);
  st_policy_free(one);
  st_policy_free(any);
}

static void record_bytes_differ_despite_complete_coverage(void) {
  shell_record_inputs_t in = queue_inputs();
  st_policy_t *p = make_shape("worker *");
  sg_record_rule_t rule = {.id = 1, .form = {.shape = p}, .delimiter = '\n'};
  shell_record_file_t file = {SPAN("queue"), SPAN(" A \nB\0C\n")};
  in.files = &file;
  in.file_count = 1;
  sg_record_result_t r =
      sg_record_evaluate(shared_source, strlen(shared_source), &in, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.changed == 3 &&
        !r.coverage.missing);
  rule.require_original = true;
  CHECK(sg_record_evaluate(shared_source, strlen(shared_source), &in, &rule)
            .status == SG_EFFECT_MATCH);
  file.input = SPAN("A\n\n");
  rule.require_nonempty = true;
  r = sg_record_evaluate(shared_source, strlen(shared_source), &in, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.empty == 2 && !r.changed);
  st_policy_free(p);
}

static void last_success_does_not_cover_prior_failure(void) {
  st_policy_t *a = make_shape("worker A"), *b = make_shape("worker B");
  shell_record_inputs_t in = queue_inputs();
  sg_record_form_t second = {.shape = b, .contract = {.result = {true, 0}}};
  sg_record_rule_t rule = {
      .form = {.shape = a, .contract = {.result = {true, 7}}},
      .alternatives = &second,
      .alternative_count = 1,
      .require_success = true,
      .delimiter = '\n'};
  sg_record_result_t r =
      sg_record_evaluate(shared_source, strlen(shared_source), &in, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.failed == 1 &&
        r.coverage.summary.result.known && !r.coverage.summary.result.byte);
  rule.form.contract.result.known = false;
  r = sg_record_evaluate(shared_source, strlen(shared_source), &in, &rule);
  CHECK(r.status == SG_EFFECT_UNKNOWN && r.unresolved_status == 1 && !r.failed);
  rule.form.contract.result = (shell_record_result_t){true, 0};
  CHECK(sg_record_evaluate(shared_source, strlen(shared_source), &in, &rule)
            .status == SG_EFFECT_NO_MATCH);
  st_policy_free(a);
  st_policy_free(b);
}

static void ordered_payloads_are_not_sets(void) {
  st_policy_t *p = make_shape("ingest *");
  shell_record_inputs_t in = queue_inputs();
  in.external = SPAN("ingest");
  sg_record_rule_t rule = {.form = {.shape = p},
                           .delimiter = '\n',
                           .check_manifest = true,
                           .manifest = SPAN("1:A,1:B,")};
  CHECK(
      sg_record_evaluate(tail_source, strlen(tail_source), &in, &rule).status ==
      SG_EFFECT_NO_MATCH);
  rule.manifest = SPAN("1:B,1:A,");
  sg_record_result_t r =
      sg_record_evaluate(tail_source, strlen(tail_source), &in, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.unexpected == 3);
  rule.manifest = SPAN("1:A,1:B,1:B,");
  r = sg_record_evaluate(tail_source, strlen(tail_source), &in, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.remaining && !r.unexpected);
  rule.manifest = SPAN("1:A,1:B,0:");
  CHECK(
      sg_record_evaluate(tail_source, strlen(tail_source), &in, &rule).status ==
      SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void counted_read_does_not_invent_complete_physical_lines(void) {
  shell_record_inputs_t in = queue_inputs();
  shell_record_file_t f = {SPAN("queue"), SPAN("\xc3\xa9\nB\n")};
  in.files = &f;
  in.file_count = 1;
  in.entry.character_mode = SHELL_DEP_ENTRY_CHARACTERS_UTF8;
  st_policy_t *p = make_shape("worker *");
  sg_record_rule_t rule = {
      .form = {.shape = p}, .delimiter = '\n', .require_original = true};
  const char *exact =
      "while IFS= read -r -N 2 x; do worker \"$x\"; done <queue";
  const char *limit =
      "while IFS= read -r -n 1 x; do worker \"$x\"; done <queue";
  sg_record_result_t r = sg_record_evaluate(exact, strlen(exact), &in, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.coverage.visited == 3 &&
        r.changed == 3);
  r = sg_record_evaluate(limit, strlen(limit), &in, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.coverage.unaligned == 4 &&
        r.coverage.missing == 3);
  shell_record_guard_plan_t g;
  CHECK(shell_record_guard_plan(SPAN("read -n 0 x"), &in.entry, &g) ==
        SHELL_RECORD_UNKNOWN);
  CHECK(shell_record_guard_plan(SPAN("read -N 2 -n 1 x"), &in.entry, &g) ==
        SHELL_RECORD_UNKNOWN);
  CHECK(shell_record_guard_plan(SPAN("read -n $k x"), &in.entry, &g) ==
        SHELL_RECORD_UNKNOWN);
  st_policy_free(p);
}

static void nul_framing_has_a_separate_policy_domain(void) {
  shell_record_inputs_t in = queue_inputs();
  shell_record_file_t f = {SPAN("queue"), SPAN("a\0b\0")};
  in.files = &f;
  in.file_count = 1;
  const char *s = "while IFS= read -r -d '' x; do worker \"$x\"; done <queue";
  st_policy_t *p = make_shape("worker *");
  sg_record_rule_t rule = {.form = {.shape = p}, .require_original = true};
  sg_record_result_t r = sg_record_evaluate(s, strlen(s), &in, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.coverage.visited == 3 &&
        !r.changed);
  rule.delimiter = '\n';
  r = sg_record_evaluate(s, strlen(s), &in, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.coverage.unaligned == 2);
  shell_record_guard_plan_t g;
  CHECK(shell_record_guard_plan(SPAN("read -d : x"), &in.entry, &g) ==
            SHELL_RECORD_OK &&
        g.loop.reader.delimiter == ':');
  CHECK(shell_record_guard_plan(SPAN("read -d $d x"), &in.entry, &g) ==
        SHELL_RECORD_UNKNOWN);
  st_policy_free(p);
}

static void implicit_reply_is_not_an_explicit_ifs_target(void) {
  shell_record_inputs_t in = queue_inputs();
  shell_record_guard_plan_t g;
  in.entry.known_ifs = false;
  CHECK(shell_record_guard_plan(SPAN("read -r -d x"), &in.entry, &g) ==
            SHELL_RECORD_OK &&
        !g.loop.reader.target_count && g.loop.reader.delimiter == 'x' &&
        g.targets[0].length == 5);
  CHECK(shell_record_guard_plan(SPAN("read -r -d"), &in.entry, &g) ==
        SHELL_RECORD_UNKNOWN);
  CHECK(shell_record_guard_plan(SPAN("read -r job"), &in.entry, &g) ==
        SHELL_RECORD_UNKNOWN);
  shell_record_file_t f = {SPAN("queue"), SPAN(" a \nb")};
  in.files = &f;
  in.file_count = 1;
  const char *s =
      "while read -r || [[ -n $REPLY ]]; do worker \"$REPLY\"; done <queue";
  st_policy_t *p = make_shape("worker *");
  sg_record_rule_t rule = {
      .form = {.shape = p}, .delimiter = '\n', .require_original = true};
  sg_record_result_t r = sg_record_evaluate(s, strlen(s), &in, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.coverage.visited == 3 &&
        !r.changed);
  st_policy_free(p);
}

static void last_assignment_is_the_reached_scalar(void) {
  shell_record_inputs_t in = queue_inputs();
  shell_record_file_t f = {SPAN("queue"), SPAN("id:A:B\nz:C")};
  in.files = &f;
  in.file_count = 1;
  st_policy_t *p = make_shape("worker *");
  sg_record_rule_t rule = {.form = {.shape = p},
                           .delimiter = '\n',
                           .check_manifest = true,
                           .manifest = SPAN("3:A:B,1:C,")};
  const char *s =
      "while IFS=: read -r x x || [[ -n $x ]]; do worker \"$x\"; done <queue";
  CHECK(sg_record_evaluate(s, strlen(s), &in, &rule).status ==
        SG_EFFECT_NO_MATCH);
  s = "while IFS=: read -r key value || [[ -n $key ]]; do worker \"$value\"; "
      "done <queue";
  CHECK(sg_record_evaluate(s, strlen(s), &in, &rule).status ==
        SG_EFFECT_NO_MATCH);
  f.input = SPAN("a:b\n:tail");
  sg_record_result_t r = sg_record_evaluate(s, strlen(s), &in, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.coverage.missing == 2 &&
        r.coverage.summary.last.assigned.fields[1].length == 4);
  st_policy_free(p);
}

static void descriptor_selected_read_has_real_shared_cursor(void) {
  shell_record_inputs_t in = queue_inputs();
  st_policy_t *p = make_shape("worker *");
  sg_record_rule_t rule = {
      .form = {.shape = p,
               .contract = {.mode = SHELL_RECORD_TAKE_RECORDS,
                            .delimiter = '\n',
                            .demand = 1}},
      .delimiter = '\n'};
  const char *s =
      "while read -r -u 3 job; do worker \"$job\" <&3; done 3<queue";
  sg_record_result_t r = sg_record_evaluate(s, strlen(s), &in, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.coverage.missing == 2 &&
        r.coverage.summary.shared_bytes == 2);
  s = "while read -u 3 -r job; do worker \"$job\" </dev/null; done 3<queue";
  CHECK(sg_record_evaluate(s, strlen(s), &in, &rule).status ==
        SG_EFFECT_NO_MATCH);
  s = "while read -u 4 job; do worker \"$job\" </dev/null; done 3<queue";
  CHECK(sg_record_evaluate(s, strlen(s), &in, &rule).status ==
        SG_EFFECT_UNKNOWN);
  shell_record_guard_plan_t g;
  CHECK(shell_record_guard_plan(SPAN("read -u 3 -u 4 job"), &in.entry, &g) ==
        SHELL_RECORD_UNKNOWN);
  CHECK(shell_record_guard_plan(SPAN("read -u $fd job"), &in.entry, &g) ==
        SHELL_RECORD_UNKNOWN);
  st_policy_free(p);
}

static void two_opens_of_queue_are_not_a_duplicate(void) {
  shell_record_inputs_t in = queue_inputs();
  st_policy_t *p = make_shape("worker *");
  sg_record_rule_t rule = {
      .form = {.shape = p,
               .contract = {.mode = SHELL_RECORD_TAKE_RECORDS,
                            .delimiter = '\n',
                            .demand = 1}},
      .delimiter = '\n'};
  const char *independent =
      "while read -r -u 3 job; do worker \"$job\"; done 3<queue <queue";
  const char *alias =
      "while read -r -u 3 job; do worker \"$job\"; done 3<queue <&3";
  sg_record_result_t r =
      sg_record_evaluate(independent, strlen(independent), &in, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH &&
        r.coverage.summary.private_bytes == 4 &&
        !r.coverage.summary.short_reads);
  r = sg_record_evaluate(alias, strlen(alias), &in, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.coverage.missing == 2 &&
        r.coverage.summary.shared_bytes == 2);
  const char *bad = "while read -u 3 job; do worker \"$job\"; done <&3 3<queue";
  CHECK(sg_record_evaluate(bad, strlen(bad), &in, &rule).status ==
        SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void here_string_is_not_a_file_or_an_unterminated_stream(void) {
  shell_record_inputs_t in = queue_inputs();
  char buffer[32];
  in.inline_storage = buffer;
  in.inline_capacity = sizeof buffer;
  in.files = NULL;
  in.file_count = 0;
  const char *s = "while IFS= read -r job; do worker \"$job\"; done <<< 'A\nB'";
  st_policy_t *p = make_shape("worker *");
  sg_record_rule_t rule = {.form = {.shape = p},
                           .delimiter = '\n',
                           .check_manifest = true,
                           .manifest = SPAN("1:A,1:B,")};
  sg_record_result_t r = sg_record_evaluate(s, strlen(s), &in, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && !r.coverage.partial &&
        !memcmp(buffer, "A\nB\n", 4));
  in.inline_capacity = 3;
  CHECK(sg_record_evaluate(s, strlen(s), &in, &rule).analysis ==
        SHELL_RECORD_LIMITED);
  in.inline_capacity = sizeof buffer;
  s = "while read job; do worker \"$job\"; done <<< \"$unknown\"";
  CHECK(sg_record_evaluate(s, strlen(s), &in, &rule).status ==
        SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void utf8_request_and_cumulative_byte_caps(void) {
  shell_record_inputs_t in = queue_inputs();
  in.entry.character_mode = SHELL_DEP_ENTRY_CHARACTERS_UTF8;
  in.external = SPAN("ingest");
  shell_record_file_t f = {SPAN("list"), SPAN("\xc3\xa9\xc3\xa9\nA")};
  in.files = &f;
  in.file_count = 1;
  st_policy_t *p = make_shape("ingest *");
  sg_record_rule_t rule = {.form = {.shape = p},
                           .delimiter = '\n',
                           .bound_field = true,
                           .field_limit = 3,
                           .bound_total = true,
                           .total_limit = 4};
  sg_record_result_t r =
      sg_record_evaluate(tail_source, strlen(tail_source), &in, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.over_field == 1 && r.over_total == 2 &&
        r.largest_field == 4 && r.total_bytes == 5);
  rule.field_limit = 4;
  rule.total_limit = 5;
  CHECK(
      sg_record_evaluate(tail_source, strlen(tail_source), &in, &rule).status ==
      SG_EFFECT_NO_MATCH);
  rule.total_limit = 0;
  CHECK(sg_record_evaluate(tail_source, strlen(tail_source), &in, &rule)
            .over_total == 3);
  st_policy_free(p);
}

static void marker_does_not_inherit_the_unmarked_policy(void) {
  shell_record_inputs_t in = queue_inputs();
  shell_record_file_t f = {SPAN("queue"), SPAN("-flag\n")};
  in.files = &f;
  in.file_count = 1;
  const char *s = "while read -r job; do worker -- \"$job\"; done <queue";
  st_policy_t *p = make_shape("worker -- *"), *other = make_shape("worker *");
  sg_record_rule_t rule = {
      .form = {.shape = p}, .delimiter = '\n', .require_original = true};
  CHECK(sg_record_evaluate(s, strlen(s), &in, &rule).status ==
        SG_EFFECT_NO_MATCH);
  CHECK(sg_record_evaluate(shared_source, strlen(shared_source), &in, &rule)
            .status == SG_EFFECT_UNKNOWN);
  rule.form.shape = other;
  CHECK(sg_record_evaluate(s, strlen(s), &in, &rule).status ==
        SG_EFFECT_UNKNOWN);
  shell_record_request_t r = {
      .command = SPAN("worker"), .argument = SPAN("-flag"), .marker = true};
  char b[32];
  size_t n;
  CHECK(shell_record_netargv(&r, b, sizeof b, &n) == SHELL_RECORD_OK &&
        n == 22 && !memcmp(b, "6:worker,2:--,5:-flag,", 22));
  st_policy_free(p);
  st_policy_free(other);
}

static void empty_other_input_cannot_discharge_a_named_queue(void) {
  shell_record_inputs_t in = queue_inputs();
  st_policy_t *p = make_shape("worker *");
  sg_record_rule_t rule = {
      .form = {.shape = p}, .delimiter = '\n', .required_input = SPAN("queue")};
  const char *s =
      "while read -u 3 job; do worker \"$job\"; done <queue 3<&0 </dev/null";
  sg_record_result_t r = sg_record_evaluate(s, strlen(s), &in, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.coverage.records == 2);
  s = "while read -u 3 job; do worker \"$job\"; done </dev/null 3<&0 <queue";
  r = sg_record_evaluate(s, strlen(s), &in, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.wrong_input && !r.coverage.records);
  char buffer[8];
  in.inline_storage = buffer;
  in.inline_capacity = sizeof buffer;
  s = "while read job; do worker \"$job\"; done <<< 'A'";
  CHECK(sg_record_evaluate(s, strlen(s), &in, &rule).wrong_input);
  st_policy_free(p);
}

static void reachable_open_capability_need_not_consume(void) {
  shell_record_inputs_t in = queue_inputs();
  st_policy_t *p = make_shape("worker *");
  sg_record_rule_t rule = {
      .form = {.shape = p}, .delimiter = '\n', .forbid_shared_inputs = 8};
  const char *s =
      "while read job; do worker \"$job\" 3<&0 </dev/null; done <queue";
  sg_record_result_t r = sg_record_evaluate(s, strlen(s), &in, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.exposed == 8 &&
        !r.coverage.summary.shared_bytes && !r.coverage.missing);
  s = "while read job; do worker \"$job\" 3<&0 </dev/null 4<&3-; done <queue";
  r = sg_record_evaluate(s, strlen(s), &in, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.exposed == 16);
  s = "while read job; do worker \"$job\" 3<&0; done </dev/null";
  r = sg_record_evaluate(s, strlen(s), &in, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && !r.exposed);
  st_policy_free(p);
}

static void worker_can_select_an_auxiliary_alias(void) {
  shell_record_inputs_t in = queue_inputs();
  st_policy_t *p = make_shape("worker *");
  sg_record_rule_t rule = {
      .form = {.shape = p,
               .contract = {.input_fd = 4,
                            .mode = SHELL_RECORD_TAKE_RECORDS,
                            .demand = 1,
                            .delimiter = '\n'}},
      .delimiter = '\n'};
  const char *s =
      "while read -r job; do worker \"$job\" 4<&0 </dev/null; done <queue";
  sg_record_result_t r = sg_record_evaluate(s, strlen(s), &in, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.coverage.missing == 2 &&
        r.exposed == 16 && r.coverage.summary.shared_bytes == 2);
  rule.form.contract.input_fd = 0;
  CHECK(sg_record_evaluate(s, strlen(s), &in, &rule).status ==
        SG_EFFECT_NO_MATCH);
  rule.form.contract.input_fd = 3;
  CHECK(sg_record_evaluate(s, strlen(s), &in, &rule).status ==
        SG_EFFECT_UNKNOWN);
  sg_record_form_t alt = rule.form;
  rule.form.contract.input_fd = 0;
  rule.alternatives = &alt;
  rule.alternative_count = 1;
  CHECK(sg_record_evaluate(s, strlen(s), &in, &rule).status ==
        SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void request_result_survives_transfer_for_policy(void) {
  shell_record_inputs_t in = queue_inputs();
  st_policy_t *p = make_shape("worker *");
  sg_record_rule_t rule = {
      .form = {.shape = p, .contract = {.result = {true, 9}}},
      .require_success = true,
      .delimiter = '\n'};
  const char *s = "while read -r job; do worker \"$job\"; break; done <queue";
  sg_record_result_t r = sg_record_evaluate(s, strlen(s), &in, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.failed == 1 &&
        r.coverage.missing == 2 && r.coverage.summary.guards == 1 &&
        r.coverage.summary.exit == SHELL_RECORD_BREAK &&
        r.coverage.summary.result.known && !r.coverage.summary.result.byte);
  s = "while read job; do worker \"$job\" </dev/null; continue; done <queue";
  r = sg_record_evaluate(s, strlen(s), &in, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.failed == 3 && !r.coverage.missing &&
        !r.coverage.summary.result.byte && r.coverage.summary.guards == 3);
  s = "while read job; do worker \"$job\"; break; echo after; done <queue";
  CHECK(sg_record_evaluate(s, strlen(s), &in, &rule).status ==
        SG_EFFECT_UNKNOWN);
  st_policy_free(p);
}

static void conditional_transfer_needs_actual_outcome(void) {
  shell_record_inputs_t in = queue_inputs();
  st_policy_t *p = make_shape("worker *");
  sg_record_rule_t rule = {.form = {.shape = p}, .delimiter = '\n'};
  const char *s = "while read job; do worker \"$job\" || break; done <queue";
  CHECK(sg_record_evaluate(s, strlen(s), &in, &rule).status ==
        SG_EFFECT_UNKNOWN);
  rule.form.contract.result = (shell_record_result_t){true, 3};
  sg_record_result_t r = sg_record_evaluate(s, strlen(s), &in, &rule);
  CHECK(r.status == SG_EFFECT_MATCH && r.failed == 1 &&
        r.coverage.missing == 2 &&
        r.coverage.summary.exit == SHELL_RECORD_BREAK);
  rule.form.contract.result.byte = 0;
  CHECK(sg_record_evaluate(s, strlen(s), &in, &rule).status ==
        SG_EFFECT_NO_MATCH);
  s = "while read job; do worker \"$job\" && break; done <queue";
  CHECK(sg_record_evaluate(s, strlen(s), &in, &rule).coverage.missing == 2);
  rule.form.contract.result.byte = 5;
  r = sg_record_evaluate(s, strlen(s), &in, &rule);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.failed == 3 &&
        r.coverage.summary.result.byte == 5);
  st_policy_free(p);
}

static void dequoted_remainder_uses_distinct_trailing_ifs_rules(void) {
  static const struct {
    const char *bytes, *expected, *ifs;
    unsigned targets;
    unsigned status;
  } cases[] = {
      {"a\\ \n", "a ", " ", 1, 0},       {"a \\ \n", "a", " ", 1, 0},
      {"a b\\ ", "a b", " ", 1, 1},      {"a b\\ \n", "b ", " ", 2, 0},
      {"a b c\\ \n", "b c", " ", 2, 0},  {"a:b:\\ ", "b:", ": ", 2, 1},
      {"a b\\\t\n", "a b\t", " ", 1, 0}, {"a b\\ \n", "a b ", "", 1, 0}};
  for (unsigned j = 0; j < sizeof cases / sizeof *cases; ++j) {
    shell_record_table_t t = {0};
    shell_record_read_t r;
    shell_record_reader_t q = {.target_count = cases[j].targets,
                               .delimiter = '\n',
                               .ifs = {cases[j].ifs, strlen(cases[j].ifs)}};
    CHECK(shell_record_open(
              &t, 0,
              (shell_record_bytes_t){cases[j].bytes, strlen(cases[j].bytes)}) ==
          SHELL_RECORD_OK);
    CHECK(shell_record_assign(&t, 0, &q, &r) == SHELL_RECORD_OK &&
          r.status == cases[j].status);
    const shell_dep_read_literal_field_t *f =
        &r.assigned.fields[cases[j].targets - 1u];
    CHECK(f->length == strlen(cases[j].expected) &&
          !memcmp(r.assigned.bytes + f->offset, cases[j].expected, f->length));
  }
}

static void independent_contracts_keep_one_strongest_witness(void) {
  shell_record_inputs_t in = queue_inputs();
  st_policy_t *p = make_shape("worker *");
  sg_record_rule_t *rules = calloc(5000, sizeof *rules);
  CHECK(rules);
  for (unsigned i = 0; i < 5000; ++i)
    rules[i] = (sg_record_rule_t){
        .id = 1u + i, .form = {.shape = p}, .delimiter = '\n'};
  sg_record_result_t r = sg_record_evaluate_set(
      shared_source, strlen(shared_source), &in, rules, 5000);
  CHECK(r.status == SG_EFFECT_NO_MATCH && r.rule_id == 1 &&
        r.coverage.visited == 3);
  rules[1].require_success = true;
  rules[2].require_success = true;
  r = sg_record_evaluate_set(shared_source, strlen(shared_source), &in, rules,
                             4);
  CHECK(r.status == SG_EFFECT_UNKNOWN && r.rule_id == 2);
  rules[3].form.contract = (shell_record_contract_t){
      .mode = SHELL_RECORD_TAKE_RECORDS, .demand = 1, .delimiter = '\n'};
  rules[4].bound_total = true;
  r = sg_record_evaluate_set(shared_source, strlen(shared_source), &in, rules,
                             5000);
  CHECK(r.status == SG_EFFECT_MATCH && r.rule_id == 4 &&
        r.coverage.missing == 2 && r.coverage.summary.shared_bytes == 2);
  free(rules);
  st_policy_free(p);
}

int main(void) {
  independent_contracts_keep_one_strongest_witness();
  dequoted_remainder_uses_distinct_trailing_ifs_rules();
  conditional_transfer_needs_actual_outcome();
  request_result_survives_transfer_for_policy();
  worker_can_select_an_auxiliary_alias();
  reachable_open_capability_need_not_consume();
  empty_other_input_cannot_discharge_a_named_queue();
  marker_does_not_inherit_the_unmarked_policy();
  utf8_request_and_cumulative_byte_caps();
  here_string_is_not_a_file_or_an_unterminated_stream();
  two_opens_of_queue_are_not_a_duplicate();
  descriptor_selected_read_has_real_shared_cursor();
  last_assignment_is_the_reached_scalar();
  implicit_reply_is_not_an_explicit_ifs_target();
  nul_framing_has_a_separate_policy_domain();
  counted_read_does_not_invent_complete_physical_lines();
  ordered_payloads_are_not_sets();
  last_success_does_not_cover_prior_failure();
  record_bytes_differ_despite_complete_coverage();
  overlapping_models_never_guess_a_cursor();
  effect_queue_consumption_and_tail_recovery();
  only_exact_trie_forms_supply_consumption();
  canonical_argv_preserves_empty_and_punctuation();
  real_requests_advance_the_loop_input();
  only_complete_bound_programs_are_prepared();
  redirect_list_rejects_partial_or_dynamic_roles();
  command_field_must_be_whole_and_quoted();
  recovery_requires_the_written_scalar();
  temporary_ifs_restores_external_context();
  guard_binds_real_destination_and_entry_ifs();
  only_uniquely_certified_spellings_bind();
  one_while_owner_not_a_script_prefix();
  missing_witness_distinguishes_terminal_failure();
  coverage_uses_original_offsets();
  transfer_owns_the_last_record();
  worker_and_guard_interleave_actual_offsets();
  loop_status_is_not_the_final_failed_guard();
  suffix_is_not_a_complete_record();
  external_read_shares_only_the_original_open();
  snapshot_route_before_rebinding();
  recovery_uses_selected_destination();
  character_budget_is_not_byte_budget();
  escaped_ifs_and_partial_remainder();
  failed_read_commits_assignment();
  stable_open_aliases();
  physical_extent_inventory();
  return 0;
}
