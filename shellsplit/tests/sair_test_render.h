#ifndef SHELLSPLIT_TEST_SAIR_RENDER_H
#define SHELLSPLIT_TEST_SAIR_RENDER_H

#include "../src/shell_depgraph_internal.h"
#include "shell_processor.h"

/* C bridge to the internal IR renderer for the C++ test/fuzz oracles. The
 * supplied source and IR are unchanged and their arena is still borrowed. */
shell_process_status_t shellsplit_test_render_sair(
    const char *source, size_t length, const shell_analysis_ir_t *ir,
    const shell_process_limits_t *limits, shell_netstring_buffer_t *raw,
    shell_netstring_buffer_t *typed, size_t *count);

#endif
