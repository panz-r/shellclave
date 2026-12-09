#include "sair_test_render.h"
#include "../src/shell_processor_internal.h"
#include "../src/shell_source_runtime_internal.h"

shell_process_status_t shellsplit_test_render_sair(
    const char *source, size_t length, const shell_analysis_ir_t *ir,
    const shell_process_limits_t *limits, shell_netstring_buffer_t *raw,
    shell_netstring_buffer_t *typed, size_t *count) {
  shell_source_operation_begin(source, length);
  shell_process_status_t status =
      shell_build_anomaly_netseqs_from_ir(ir, NULL, limits, raw, typed, count);
  shell_source_operation_end();
  return status;
}
