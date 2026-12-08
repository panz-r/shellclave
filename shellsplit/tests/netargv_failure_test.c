/* Standalone GNU ld/lld --wrap regression; link against static shellsplit:
 * -Wl,--wrap=shell_measure_processed_word,--wrap=shell_write_processed_word
 * Fail legitimate status-returning operations, without relying on particular
 * parser work-budget accounting or allocation order. */
#include "shell_processor.h"
#include "shell_sequence.h"
#include <stdio.h>
#include <string.h>

static size_t call_count, fail_at;
static bool fail_write;

shell_process_status_t __real_shell_measure_processed_word(const char *, size_t,
                                                           size_t *);
shell_process_status_t __real_shell_write_processed_word(const char *, size_t,
                                                         char *, size_t,
                                                         size_t *);

shell_process_status_t __wrap_shell_measure_processed_word(const char *source,
                                                           size_t length,
                                                           size_t *out) {
  if (!fail_write && ++call_count == fail_at) {
    *out = 0;
    return SHELL_PROCESS_EOUTPUT_LIMIT;
  }
  return __real_shell_measure_processed_word(source, length, out);
}

shell_process_status_t
__wrap_shell_write_processed_word(const char *source, size_t length, char *out,
                                  size_t capacity, size_t *written) {
  if (fail_write && ++call_count == fail_at) {
    *written = 0;
    return SHELL_PROCESS_EOUTPUT_LIMIT;
  }
  return __real_shell_write_processed_word(source, length, out, capacity,
                                           written);
}

int main(void) {
  static const char source[] = "echo hello";
  static const char expected[] = "15:4:echo,5:hello,,";
  for (unsigned mode = 0; mode < 2; ++mode) {
    fail_write = mode != 0;
    /* Discover the number of operations in a successful render first. */
    size_t operations = 0;
    for (fail_at = 0; fail_at <= operations; ++fail_at) {
      call_count = 0;
      shell_netstring_buffer_t sequence = {0};
      size_t count = 0;
      bool features = false;
      shell_process_status_t status = shell_build_netargv_sequence_buffer(
          source, sizeof(source) - 1, NULL, &sequence, &count, &features);
      bool correct;
      if (!fail_at) {
        operations = call_count;
        correct = operations > 0 && status == SHELL_PROCESS_OK && count == 1 &&
                  !features && sequence.length == sizeof(expected) - 1 &&
                  !memcmp(sequence.data, expected, sizeof(expected) - 1);
      } else {
        correct = status == SHELL_PROCESS_EOUTPUT_LIMIT && !sequence.data &&
                  !sequence.length && !count && !features;
      }
      shell_netstring_buffer_free(&sequence);
      if (!correct) {
        fprintf(stderr, "netargv fault mode=%u call=%zu status=%d\n", mode,
                fail_at, (int)status);
        return 1;
      }
    }
  }
  puts("netargv measurement and emission fault injection passed");
  return 0;
}
