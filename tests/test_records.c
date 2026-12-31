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

int main(void) {
  failed_read_commits_assignment();
  stable_open_aliases();
  physical_extent_inventory();
  return 0;
}
