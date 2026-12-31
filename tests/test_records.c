#include "shell_records.h"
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

int main(void) {
  physical_extent_inventory();
  return 0;
}
