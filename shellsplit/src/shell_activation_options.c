#include "shell_activation.h"
#include "shell_ascii.h"
#include "shell_builtin_internal.h"
#include "shell_depgraph_internal.h"
#include <string.h>

typedef struct {
  const char *s;
  shell_act_args_t data;
} option_view_t;
static bool read_field(unsigned index, char *bytes, size_t capacity,
                       size_t *written, void *opaque) {
  const option_view_t *view = opaque;
  if (index >= view->data.count)
    return false;
  shell_source_span_t v = view->data.fields[index];
  if (v.length > capacity)
    return false;
  memcpy(bytes, view->s + v.start, v.length);
  *written = v.length;
  return true;
}
shell_dep_error_t shell_act_option_step(const char *s, shell_source_span_t spec,
                                        shell_source_span_t name,
                                        shell_act_args_t data,
                                        shell_act_scan_pos_t pos,
                                        shell_act_option_t *out) {
  if (data.count > SHELL_ACT_ARGS)
    return SHELL_DEP_ETRUNC;
  if (!pos.index || pos.index > data.count + 1u || !pos.offset ||
      pos.offset > UINT16_MAX || !spec.length || !name.length)
    return SHELL_DEP_EUNMODELED;
  for (unsigned j = 0; j < spec.length; j++) {
    unsigned char c = (unsigned char)s[spec.start + j];
    if (!shell_ascii_alnum(c) && c != ':')
      return SHELL_DEP_EUNMODELED;
  }
  for (unsigned j = 0; j < name.length; j++) {
    unsigned char c = (unsigned char)s[name.start + j];
    if ((!j && shell_ascii_digit(c)) || (!shell_ascii_alnum(c) && c != '_'))
      return SHELL_DEP_EUNMODELED;
  }
  if (!shell_builtin_plain_scalar_name(s + name.start, name.length) ||
      (name.length == 6 && !memcmp(s + name.start, "OPTARG", 6)))
    return SHELL_DEP_EUNMODELED;
  /* Only simple, inert header roles reach the shared option selector.
   * The actual arguments stay behind its indexed data reader. */
  shell_dep_cmd_t cmd = {.kind = SHELL_COMMAND_SIMPLE,
                         .effective_command_known = true,
                         .effective_command_wrapper = SHELL_DEP_COMMAND_DIRECT,
                         .token_count = 3,
                         .tokens = {"getopts", s + spec.start, s + name.start},
                         .token_lens = {7, spec.length, name.length}};
  option_view_t view = {s, data};
  shell_dep_getopts_fresh_result_t result;
  shell_dep_getopts_cursor_t cursor = {(uint8_t)(pos.index - 1u),
                                       (uint16_t)pos.offset};
  if (!shell_dep_getopts_reached_result_at(&cmd, data.count, read_field,
                                           read_field, &view, cursor, &result))
    return SHELL_DEP_EUNMODELED;
  shell_act_option_t step = {
      .before = pos,
      .after = {result.next.argument + 1u, result.next.offset},
      .option = result.option,
      .present = result.optarg_present};
  if (result.raw_return == SHELL_DEP_RETURN_FAILURE) {
    step.raw = 1;
    step.marker = step.after.index != pos.index;
  } else if (result.raw_return == SHELL_DEP_RETURN_SUCCESS &&
             pos.index <= data.count) {
    shell_source_span_t word = data.fields[pos.index - 1u];
    if (pos.offset >= word.length)
      return SHELL_DEP_EUNMODELED;
    step.letter = (shell_source_span_t){word.start + pos.offset, 1};
    if (step.present) {
      if (step.option == '?' || step.option == ':')
        step.argument = step.letter;
      else if (pos.offset + 1u < word.length)
        step.argument = (shell_source_span_t){word.start + pos.offset + 1u,
                                              word.length - pos.offset - 1u};
      else if (pos.index < data.count)
        step.argument = data.fields[pos.index];
      else
        return SHELL_DEP_EUNMODELED;
    }
  } else
    return SHELL_DEP_EUNMODELED;
  if (step.raw)
    step.kind = step.marker ? SHELL_ACT_MARKER : SHELL_ACT_STOP;
  else if (step.option == '?' || step.option == ':') {
    char bad = s[step.letter.start];
    const char *match = bad == ':' || bad == '?'
                            ? NULL
                            : memchr(s + spec.start, bad, spec.length);
    step.kind =
        match && match + 1 < s + spec.start + spec.length && match[1] == ':'
            ? SHELL_ACT_MISSING_VALUE
            : SHELL_ACT_UNKNOWN_OPTION;
    if (step.present)
      step.argument_field = pos.index;
  } else if (step.present) {
    bool separate = step.after.index == pos.index + 2u;
    step.kind = separate ? SHELL_ACT_SEPARATE : SHELL_ACT_ATTACHED;
    step.argument_field = pos.index + (unsigned)separate;
  }
  if (step.raw && step.after.index <= data.count) {
    step.remaining = true;
    step.next_field = data.fields[step.after.index - 1u];
  }
  *out = step;
  return SHELL_DEP_OK;
}