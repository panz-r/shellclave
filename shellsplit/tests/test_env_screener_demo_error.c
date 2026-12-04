/* Exercise the real demo with the existing fault-injection library. A failed
 * entropy measurement must not be interpreted as a negative detection. */
#define _POSIX_C_SOURCE 200809L
#include "test_allocator.h"

#define main env_screener_demo_main
#include "../tools/env_screener_demo.c"
#undef main

#define CHECK(condition)                                                       \
  do {                                                                         \
    if (!(condition)) {                                                        \
      fprintf(stderr, "failed: %s at %d\n", #condition, __LINE__);             \
      exit(EXIT_FAILURE);                                                      \
    }                                                                          \
  } while (0)

static int run_demo(void) {
  char *args[] = {"env_screener_demo", "-m", "1",
                  "TEST=abcdefghijklmnopqrstuvwx", NULL};
  optind = 1;
  return env_screener_demo_main(4, args);
}

int main(void) {
  shellsplit_test_alloc_reset();
  CHECK(run_demo() == 0);
  size_t allocations = shellsplit_test_alloc_count();
  CHECK(allocations > 0);

  for (size_t fail_at = 1; fail_at <= allocations; fail_at++) {
    FILE *output = tmpfile();
    CHECK(output != NULL);
    CHECK(fflush(stdout) == 0);
    int saved_stdout = dup(STDOUT_FILENO);
    CHECK(saved_stdout >= 0);
    CHECK(dup2(fileno(output), STDOUT_FILENO) >= 0);
    shellsplit_test_alloc_fail_at(fail_at);
    int status = run_demo();
    shellsplit_test_alloc_reset();
    CHECK(fflush(stdout) == 0);
    CHECK(dup2(saved_stdout, STDOUT_FILENO) >= 0);
    CHECK(close(saved_stdout) == 0);
    CHECK(fseek(output, 0, SEEK_SET) == 0);
    char text[8192];
    size_t length = fread(text, 1, sizeof(text) - 1, output);
    CHECK(!ferror(output) && feof(output));
    text[length] = '\0';
    CHECK(fclose(output) == 0);
    CHECK(status != 0);
    CHECK(strstr(text, "Verdict:") == NULL);
    CHECK(strstr(text, "Decision:") == NULL);
  }
  return EXIT_SUCCESS;
}
