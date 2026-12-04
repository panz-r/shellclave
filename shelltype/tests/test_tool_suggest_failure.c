/* Inject failure into the actual learner suggestion generation, before the
 * tool opens the report or publishes the learner state. */
#define _GNU_SOURCE
#include "shelltype.h"
#include "test_allocator.h"
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static bool generation_failed;
static SHELL_NONNULL(1, 2, 3) st_error_t
    fail_suggest(st_learner_t *learner, st_suggestion_t **suggestions,
                 size_t *count) {
  st_test_alloc_fail_at(1);
  st_error_t error = st_learner_suggest_checked(learner, suggestions, count);
  st_test_alloc_reset();
  generation_failed = error != ST_OK && !*suggestions && *count == 0;
  return error;
}

#define st_learner_suggest_checked fail_suggest
#define main shelltype_tool_main
#include "../tools/shelltype-tool.c"
#undef main
#undef st_learner_suggest_checked

static bool check_checked_api(void) {
  st_learner_config_t config = {
      .min_support = 1, .min_confidence = 0, .max_suggestions = 8};
  st_learner_t *learner = st_learner_new(&config);
  if (!learner)
    return false;
  st_suggestion_t *suggestions = NULL;
  size_t count = 42;
  bool ok =
      st_learner_suggest_checked(learner, &suggestions, &count) == ST_OK &&
      !suggestions && count == 0;
  st_suggestion_list_free(suggestions, count);
  ok = ok && st_learner_feed_netargv_view(
                 learner,
                 (st_netargv_view_t){.data = "4:echo,", .length = 7}) == ST_OK;
  suggestions = NULL;
  count = 0;
  st_test_alloc_reset();
  st_error_t result = st_learner_suggest_checked(learner, &suggestions, &count);
  size_t allocations = st_test_alloc_count();
  st_test_alloc_reset();
  ok = ok && result == ST_OK && suggestions && count > 0 && allocations > 0;
  st_suggestion_list_free(suggestions, count);
  for (size_t i = 1; i <= allocations; i++) {
    suggestions = NULL;
    count = 42;
    st_test_alloc_fail_at(i);
    result = st_learner_suggest_checked(learner, &suggestions, &count);
    st_test_alloc_reset();
    ok = ok && result != ST_OK && !suggestions && count == 0;
    st_suggestion_list_free(suggestions, count);
  }
  st_learner_free(learner);
  return ok;
}

int main(void) {
  if (!check_checked_api()) {
    fprintf(stderr, "checked suggestion API failed its contract\n");
    return EXIT_FAILURE;
  }
  char path[] = "/tmp/shelltype-suggest-error-XXXXXX";
  int fd = mkstemp(path);
  if (fd < 0)
    return EXIT_FAILURE;
  FILE *fp = fdopen(fd, "wb");
  if (!fp) {
    close(fd);
    unlink(path);
    return EXIT_FAILURE;
  }
  bool ok = fputs("7:4:echo,,", fp) >= 0;
  ok = fclose(fp) == 0 && ok;
  char report[] = "/tmp/shelltype-suggest-report-XXXXXX";
  int report_fd = mkstemp(report);
  if (report_fd < 0) {
    unlink(path);
    return EXIT_FAILURE;
  }
  const char sentinel[] = "preserve report";
  ok = write(report_fd, sentinel, sizeof(sentinel)) ==
           (ssize_t)sizeof(sentinel) &&
       ok;
  ok = close(report_fd) == 0 && ok;
  char *args[] = {"shelltype-tool", "--input",       path,
                  "--suggest",      "--min-support", "1",
                  "--output",       report,          NULL};
  int status = ok ? shelltype_tool_main(8, args) : 0;
  fp = fopen(report, "rb");
  char contents[sizeof(sentinel)] = {0};
  bool preserved =
      fp && fread(contents, 1, sizeof(contents), fp) == sizeof(contents) &&
      memcmp(contents, sentinel, sizeof(sentinel)) == 0 && fgetc(fp) == EOF &&
      !ferror(fp);
  if (fp)
    fclose(fp);
  unlink(path);
  unlink(report);
  if (!ok || !generation_failed || status == 0 || !preserved) {
    fprintf(stderr, "generation failure: status=%d, report preserved=%d\n",
            status, preserved);
    return EXIT_FAILURE;
  }
  return EXIT_SUCCESS;
}
