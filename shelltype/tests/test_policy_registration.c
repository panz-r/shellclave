/* Registration rollback, wide trie nodes, and diagnostic transition kinds. */
#define _POSIX_C_SOURCE 200809L
#include "shelltype.h"
#include "test_allocator.h"
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(cond)                                                            \
  do {                                                                         \
    if (!(cond)) {                                                             \
      fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #cond);               \
      exit(EXIT_FAILURE);                                                      \
    }                                                                          \
  } while (0)

static st_error_t add(st_policy_t *policy, const char *cpl) {
  st_netpattern_t pattern = {0};
  CHECK(st_netpattern_from_cpl_owned(cpl, &pattern) == ST_OK);
  st_error_t rc = st_policy_add_netpattern_view(
      policy, (st_netpattern_view_t){pattern.data, pattern.length});
  st_netpattern_free(&pattern);
  return rc;
}

static void eval(st_policy_t *policy, const char *argv, st_eval_result_t *out) {
  CHECK(st_policy_eval_view(policy, (st_netargv_view_t){argv, strlen(argv)},
                            out) == ST_OK);
}

static void rollback(const char *candidate, const char *argv) {
  st_netpattern_t pattern = {0};
  CHECK(st_netpattern_from_cpl_owned(candidate, &pattern) == ST_OK);
  st_netpattern_view_t view = {pattern.data, pattern.length};
  size_t allocation_count = 0;
  size_t failures = 0;
  /* First count the successful path's allocations, then replay each failure
   * on a fresh policy. An optional allocation may fail without failing add. */
  for (size_t i = 0; i == 0 || i <= allocation_count; i++) {
    st_policy_ctx_t *ctx = st_policy_ctx_new();
    CHECK(ctx != NULL);
    st_policy_t *policy = st_policy_new(ctx);
    CHECK(policy != NULL);
    CHECK(add(policy, "tool a") == ST_OK);
    st_eval_result_t before, after;
    eval(policy, argv, &before);
    CHECK(!before.matches && before.suggestion_count > 0);
    size_t states = st_policy_state_count(policy);
    st_test_alloc_fail_at(i);
    st_error_t rc = st_policy_add_netpattern_view(policy, view);
    if (i == 0) {
      CHECK(rc == ST_OK);
      allocation_count = st_test_alloc_count();
    }
    st_test_alloc_reset();
    if (rc != ST_OK) {
      failures++;
      CHECK(rc == ST_ERR_MEMORY);
      CHECK(st_policy_rule_count(policy) == 1);
      CHECK(st_policy_state_count(policy) == states);
      eval(policy, argv, &after);
      CHECK(before.matches == after.matches);
      CHECK(before.suggestion_error == after.suggestion_error);
      CHECK(before.suggestion_count == after.suggestion_count);
      for (size_t j = 0; j < before.suggestion_count; j++) {
        CHECK(before.suggestions[j].confidence ==
              after.suggestions[j].confidence);
        CHECK(before.suggestions[j].based_on_length ==
              after.suggestions[j].based_on_length);
        CHECK(before.suggestions[j].pattern_length ==
              after.suggestions[j].pattern_length);
        CHECK(memcmp(before.suggestions[j].pattern,
                     after.suggestions[j].pattern,
                     before.suggestions[j].pattern_length) == 0);
      }
      /* The abandoned suffix must not interfere with a later successful add. */
      CHECK(st_policy_add_netpattern_view(policy, view) == ST_OK);
      CHECK(st_policy_rule_count(policy) == 2);
    }
    st_policy_free(policy);
    st_policy_ctx_release(ctx);
  }
  CHECK(failures > 0);
  printf("registration rollback: %s (%zu failures)\n", candidate, failures);
  st_netpattern_free(&pattern);
}

static void dot_kinds(void) {
  st_policy_ctx_t *ctx = st_policy_ctx_new();
  CHECK(ctx != NULL);
  st_policy_t *policy = st_policy_new(ctx);
  CHECK(policy != NULL);
  CHECK(add(policy, "tool \"#n\"") == ST_OK);
  CHECK(add(policy, "tool #n") == ST_OK);
  CHECK(add(policy, "tool --output={#path}") == ST_OK);
  CHECK(st_policy_rule_count(policy) == 3);
  char path[] = "/tmp/shelltype-dot-kinds-XXXXXX";
  int fd = mkstemp(path);
  CHECK(fd >= 0);
  CHECK(close(fd) == 0);
  CHECK(st_policy_dump_dot(policy, path) == ST_OK);
  FILE *fp = fopen(path, "r");
  CHECK(fp != NULL);
  char line[1024];
  bool literal = false, wildcard = false, compound = false;
  while (fgets(line, sizeof(line), fp)) {
    if (strstr(line, "[label=\"#n\"")) {
      if (strstr(line, "shape=box"))
        wildcard = true;
      else
        literal = true;
    }
    if (strstr(line, "--output={#path}") && strstr(line, "shape=diamond"))
      compound = true;
  }
  CHECK(fclose(fp) == 0);
  CHECK(unlink(path) == 0);
  st_policy_free(policy);
  st_policy_ctx_release(ctx);
  CHECK(literal && wildcard && compound);
  puts("DOT transition kinds passed");
}

static void clear_generalized_index(void) {
  st_policy_ctx_t *ctx = st_policy_ctx_new();
  CHECK(ctx != NULL);
  st_policy_t *policy = st_policy_new(ctx);
  CHECK(policy != NULL);
  CHECK(add(policy, "tool #n") == ST_OK);
  CHECK(st_policy_clear(policy) == ST_OK);
  CHECK(add(policy, "tool a") == ST_OK);
  CHECK(add(policy, "tool b") == ST_OK);
  CHECK(add(policy, "tool c") == ST_OK);
  size_t work = st_test_policy_subsumption_work();
  printf("literal insertion after clear: %zu subsumption comparisons\n", work);
  CHECK(work == 0);
  CHECK(st_policy_rule_count(policy) == 3);
  st_policy_free(policy);
  st_policy_ctx_release(ctx);
}

static void dot_compound_boundaries(void) {
  st_policy_ctx_t *ctx = st_policy_ctx_new();
  CHECK(ctx != NULL);
  st_policy_t *policy = st_policy_new(ctx);
  CHECK(policy != NULL);
  CHECK(add(policy, "tool \"{#n}\"{#n}") == ST_OK);
  CHECK(add(policy, "tool {#n}\"{#n}\"") == ST_OK);
  CHECK(st_policy_rule_count(policy) == 2);
  char path[] = "/tmp/shelltype-dot-affixes-XXXXXX";
  int fd = mkstemp(path);
  CHECK(fd >= 0 && close(fd) == 0);
  CHECK(st_policy_dump_dot(policy, path) == ST_OK);
  FILE *fp = fopen(path, "r");
  CHECK(fp != NULL);
  char line[1024];
  bool prefix = false, suffix = false;
  while (fgets(line, sizeof(line), fp)) {
    if (strstr(line, "shape=diamond")) {
      prefix |= strstr(line, "label=\"\\\\x7b#n\\\\x7d{#n}\"") != NULL;
      suffix |= strstr(line, "label=\"{#n}\\\\x7b#n\\\\x7d\"") != NULL;
    }
  }
  CHECK(fclose(fp) == 0);
  CHECK(unlink(path) == 0);
  st_policy_free(policy);
  st_policy_ctx_release(ctx);
  CHECK(prefix && suffix);
  puts("DOT compound boundaries passed");
}

static void wide_node(void) {
  st_policy_ctx_t *ctx = st_policy_ctx_new();
  CHECK(ctx != NULL);
  st_policy_t *policy = st_policy_new(ctx);
  CHECK(policy != NULL);
  const size_t count = (size_t)UINT16_MAX / 2 + 2;
  for (size_t i = 0; i < count; i++) {
    char cpl[32];
    snprintf(cpl, sizeof(cpl), "cmd%05zu", i);
    CHECK(add(policy, cpl) == ST_OK);
  }
  CHECK(st_policy_rule_count(policy) == count);
  CHECK(st_policy_state_count(policy) == count + 1);
  const char argv[] = "8:cmd32768,";
  bool matched = false;
  CHECK(st_policy_match_view(policy,
                             (st_netargv_view_t){argv, sizeof(argv) - 1},
                             &matched) == ST_OK &&
        matched);
  st_policy_free(policy);
  st_policy_ctx_release(ctx);
  printf("wide trie: %zu distinct branches passed\n", count);
}

int main(void) {
  rollback("tool b c d", "4:tool,1:b,1:c,");
  rollback("tool #n c d", "4:tool,3:123,1:c,");
  rollback("tool --output={#path} c d", "4:tool,15:--output=/tmp/x,1:c,");
  dot_kinds();
  clear_generalized_index();
  dot_compound_boundaries();
  wide_node();
  return 0;
}
