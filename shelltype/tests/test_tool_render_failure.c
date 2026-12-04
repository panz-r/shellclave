/* Exercise the actual tool with a genuine allocation failure in its CPL
 * renderer, rather than altering the returned suggestion or netpattern. */
#define _GNU_SOURCE
#include "shelltype.h"
#include "test_allocator.h"
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static bool render_failed;
static SHELL_NONNULL(2) st_error_t
    fail_render(st_netpattern_view_t pattern, char **cpl) {
  st_test_alloc_fail_at(1);
  st_error_t error = st_netpattern_to_cpl_view(pattern, cpl);
  st_test_alloc_reset();
  render_failed = error == ST_ERR_MEMORY;
  return error;
}

#define st_netpattern_to_cpl_view fail_render
#define main shelltype_tool_main
#include "../tools/shelltype-tool.c"
#undef main
#undef st_netpattern_to_cpl_view

int main(void) {
  char path[] = "/tmp/shelltype-render-error-XXXXXX";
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
  char *args[] = {"shelltype-tool", "--input", path, "--suggest",
                  "--min-support",  "1",       NULL};
  int status = ok ? shelltype_tool_main(6, args) : 0;
  unlink(path);
  if (!render_failed || status == 0) {
    fprintf(stderr, "renderer failure was not propagated (status=%d)\n",
            status);
    return EXIT_FAILURE;
  }
  return EXIT_SUCCESS;
}
