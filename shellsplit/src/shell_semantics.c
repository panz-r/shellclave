#include "shell_arithmetic_internal.h"
#include "shell_ascii.h"
#include "shell_bash_options_internal.h"
#include "shell_builtin_internal.h"
#include "shell_conditional_internal.h"
#include "shell_keywords_internal.h"
/* Supported-operation inspection and observer state. The lexer supplies token
 * framing; source admission and list/draft grammar own their classifications.
 */
#include "shell_case_pattern_internal.h"
#include "shell_semantics_internal.h"
#include "shell_source_internal.h"
#include "shell_test_admission_internal.h"
#include "shell_test_internal.h"
#include "shell_token_context_internal.h"
#include "shell_token_regions_internal.h"
#include "shell_token_traits_internal.h"
#include "shell_tokenizer_full_internal.h"
#include "shell_word_internal.h"
#include <string.h>

static SHELL_NONNULL(1) bool arithmetic_has_unsupported_semantics(
    const char *input, size_t length);
static _Thread_local shell_semantic_variable_observer_t
    semantic_variable_observer;
static _Thread_local shell_semantic_test_observer_t semantic_test_observer;
static _Thread_local shell_bash_option_domain_t semantic_option_domain;
static _Thread_local bool semantic_inventory_truncated;
static _Thread_local shell_semantic_token_observer_t semantic_token_observer;
static _Thread_local shell_semantic_read_fd_observer_t
    semantic_read_fd_observer;
static _Thread_local shell_semantic_process_observer_t
    semantic_process_observer;
static _Thread_local void *semantic_token_context;
static _Thread_local shell_semantic_wait_operand_observer_t
    semantic_wait_operand_observer;
static _Thread_local shell_semantic_printf_target_observer_t
    semantic_printf_target_observer;
static _Thread_local shell_semantic_arithmetic_observer_t
    semantic_arithmetic_observer;
static _Thread_local shell_semantic_array_word_observer_t semantic_array_word;
static _Thread_local void *semantic_printf_target_context;
static _Thread_local const char *semantic_case_source;
static _Thread_local const shell_parse_result_t *semantic_case_parse;
static _Thread_local bool semantic_needs_grammar;

static shell_semantic_result_t
semantic_classify(const char *input, size_t input_length,
                  bool parenthesized_substitution);

/* Bash arithmetic accepts indexed and associative array references.  They do
 * not become ordinary scalar words merely because the outer lexer represents
 * the whole expression as one ARITHMETIC token, so inspect the expression
 * before canonical callers accept it. */
bool shell_tokenizer_arithmetic_has_array_semantics(const char *input,
                                                    size_t length) {
  if (!input)
    return false;
  shell_source_substitution_scan_t scan = {0};
  scan.scope.arithmetic_scope = true;
  scan.scope.suppress_process = true;
  size_t start = 0, after = 0;
  shell_source_substitution_kind_t kind = SHELL_SOURCE_SUBST_COMMAND;
  while (shell_source_next_executable_substitution(input, length, &scan, &start,
                                                   &after, &kind) ==
         SHELL_SOURCE_SCAN_FOUND) {
    size_t content_start, content_length;
    if (!shell_source_executable_body_span(input, length, start, after, kind,
                                           &content_start, &content_length))
      return true;
    if (semantic_classify(input + content_start, content_length,
                          kind != SHELL_SOURCE_SUBST_BACKTICK) !=
        SHELL_SEMANTIC_OK)
      return true;
  }
  return scan.has_arrays;
}

/* Arithmetic grammar and proof belong to the shared private analyzer. */
static SHELL_NONNULL(1) bool arithmetic_has_unsupported_semantics(
    const char *input, size_t length) {
  return !shell_arithmetic_analyze(input, length).supported;
}

static SHELL_NONNULL(1) bool substring_has_unsupported_semantics(
    const char *input, size_t length) {
  return !shell_arithmetic_substring_supported(input, length);
}

/* The lexer deliberately exposes quote and expansion fragments separately,
 * while declaration builtins resolve their name and options after quote
 * removal across the complete shell word.  Start at the first fragment and
 * recover that full raw word before decoding static spelling.  This keeps
 * `de$'clare'` and `-$'a'` from bypassing the semantic boundary without ever
 * treating a dynamic expansion as a declaration name or option. Decode only
 * static shell spelling here: parameter, command, and arithmetic expansions
 * remain source bytes, so no runtime value can turn an ordinary word into a
 * declaration builtin. */
/* Required source/token/visitor; context follows the visitor's contract. */
static SHELL_NONNULL(1, 3, 4) bool token_visit_static_word(
    const char *input, size_t input_length, const shell_token_t *token,
    shell_source_byte_visitor_t visitor, void *context) {
  if ((!control_token_is_word(token) &&
       token->type != SHELL_TOKEN_PROCESS_SUB) ||
      token->position > input_length)
    return false;
  size_t word_end = 0;
  if (!shell_source_skip_shell_word(input, input_length, token->position,
                                    &word_end) ||
      word_end <= token->position || word_end > input_length)
    return false;
  const char *word = input + token->position;
  size_t word_length = word_end - token->position;
  return shell_source_visit_decoded_word(word, word_length, visitor, context);
}

static SHELL_NONNULL(1, 3) shell_source_builtin_kind_t
    token_static_builtin_kind(const char *input, size_t input_length,
                              const shell_token_t *token) {
  if ((!control_token_is_word(token) &&
       token->type != SHELL_TOKEN_PROCESS_SUB) ||
      token->position > input_length)
    return SHELL_SOURCE_BUILTIN_NONE;
  size_t word_end = 0;
  if (!shell_source_skip_shell_word(input, input_length, token->position,
                                    &word_end) ||
      word_end <= token->position || word_end > input_length)
    return SHELL_SOURCE_BUILTIN_NONE;
  return shell_source_static_builtin_kind(input + token->position,
                                          word_end - token->position);
}

typedef struct {
  const char *prefix;
  size_t length;
  size_t position;
  bool matches;
} word_prefix_match_t;

static SHELL_NONNULL(2) bool word_prefix_match_emit(unsigned char byte,
                                                    void *context) {
  word_prefix_match_t *match = context;
  if (match->position < match->length &&
      byte != (unsigned char)match->prefix[match->position])
    match->matches = false;
  match->position++;
  return true;
}

/* Quote removal can make several lexical tokens one option word.  Inspect its
 * leading decoded spelling without allocating so `-v\"$name\"` and
 * `'-v'\"$name\"` cannot bypass semantic admission. Dynamic material after
 * the prefix is deliberately not interpreted here. */
static SHELL_NONNULL(1, 3,
                     4) bool token_has_word_prefix(const char *input,
                                                   size_t input_length,
                                                   const shell_token_t *token,
                                                   const char *prefix) {
  word_prefix_match_t match = {
      .prefix = prefix,
      .length = strlen(prefix),
      .matches = true,
  };
  return token_visit_static_word(input, input_length, token,
                                 word_prefix_match_emit, &match) &&
         match.matches && match.position >= match.length;
}

/* Semantic roles are assigned to the full logical shell word, while lexical
 * iteration may expose quote or expansion fragments separately.  A missing
 * whole-word span is dynamic in a role where Bash would resolve a target. */
static SHELL_NONNULL(1, 3) bool semantic_word_has_dynamic_syntax(
    const char *input, size_t input_length, const shell_token_t *token,
    size_t semantic_word_end) {
  return semantic_word_end <= token->position ||
         semantic_word_end > input_length ||
         shell_source_word_has_dynamic_syntax(
             input + token->position, semantic_word_end - token->position);
}

/* These builtins either execute source in the current interpreter or mutate
 * its later command interpretation. Shellsplit models the submitted source,
 * not a second program assembled at runtime, so accepting one could let it
 * change descriptor or pipeline lifetime after validation. Reject the whole
 * static builtin form instead of attempting to parse trap handlers, aliases,
 * history replay, completion expansion/callbacks, Readline key bindings, or
 * dynamically loaded builtin grammars. */
static SHELL_NONNULL(1, 3) bool token_is_unmodeled_current_shell_builtin(
    const char *input, size_t input_length, const shell_token_t *token) {
  switch (token_static_builtin_kind(input, input_length, token)) {
  case SHELL_SOURCE_BUILTIN_BIND:
  case SHELL_SOURCE_BUILTIN_COMPGEN:
  case SHELL_SOURCE_BUILTIN_DOT:
  case SHELL_SOURCE_BUILTIN_EVAL:
  case SHELL_SOURCE_BUILTIN_LET:
  case SHELL_SOURCE_BUILTIN_MAPFILE:
  case SHELL_SOURCE_BUILTIN_POPD:
  case SHELL_SOURCE_BUILTIN_PUSHD:
  case SHELL_SOURCE_BUILTIN_READARRAY:
  case SHELL_SOURCE_BUILTIN_SOURCE:
  case SHELL_SOURCE_BUILTIN_UNALIAS:
    return true;
  default:
    return false;
  }
}

/* Registry shared by invocation semantics and the fixed dependency domain. */
static const struct {
  /* NULL means that this flag has no named -o/+o spelling. */
  const char *name;
  unsigned char short_option;
  uint8_t clean_state;
} set_options[] = {
    {"posix", 0, SHELL_BASH_OPTION_UNKNOWN},
    {"allexport", 'a', SHELL_BASH_OPTION_UNKNOWN},
    {"braceexpand", 'B', SHELL_BASH_OPTION_ON},
    {"emacs", 0, SHELL_BASH_OPTION_UNKNOWN},
    {"errexit", 'e', SHELL_BASH_OPTION_UNKNOWN},
    {"errtrace", 'E', SHELL_BASH_OPTION_UNKNOWN},
    {"functrace", 'T', SHELL_BASH_OPTION_UNKNOWN},
    {"hashall", 'h', SHELL_BASH_OPTION_UNKNOWN},
    {"histexpand", 'H', SHELL_BASH_OPTION_UNKNOWN},
    {"history", 0, SHELL_BASH_OPTION_UNKNOWN},
    {"ignoreeof", 0, SHELL_BASH_OPTION_UNKNOWN},
    {"interactive-comments", 0, SHELL_BASH_OPTION_ON},
    {"keyword", 'k', SHELL_BASH_OPTION_UNKNOWN},
    {"monitor", 'm', SHELL_BASH_OPTION_UNKNOWN},
    {"noclobber", 'C', SHELL_BASH_OPTION_UNKNOWN},
    {"noexec", 'n', SHELL_BASH_OPTION_UNKNOWN},
    {"noglob", 'f', SHELL_BASH_OPTION_OFF},
    {"nolog", 0, SHELL_BASH_OPTION_UNKNOWN},
    {"notify", 'b', SHELL_BASH_OPTION_UNKNOWN},
    {"nounset", 'u', SHELL_BASH_OPTION_UNKNOWN},
    {"onecmd", 't', SHELL_BASH_OPTION_UNKNOWN},
    {"physical", 'P', SHELL_BASH_OPTION_UNKNOWN},
    {"pipefail", 0, SHELL_BASH_OPTION_OFF},
    {"privileged", 'p', SHELL_BASH_OPTION_UNKNOWN},
    {"verbose", 'v', SHELL_BASH_OPTION_UNKNOWN},
    {"vi", 0, SHELL_BASH_OPTION_UNKNOWN},
    {"xtrace", 'x', SHELL_BASH_OPTION_UNKNOWN},
    {NULL, 'r', SHELL_BASH_OPTION_UNKNOWN},
};

_Static_assert(sizeof(set_options) / sizeof(set_options[0]) < 32,
               "set option names must fit their selector mask");

/* These entries describe the launcher, not a writable shopt variable. */
enum {
  SHOPT_LAUNCH_ONLY = 1u << 7,
  /* History error/review modes act on the interactive Readline editor.
   * Neither can change parsing, expansion, or control in the supported
   * noninteractive -c executor. Their observed Boolean state is unknown
   * until a flow consumer can establish it. */
  SHOPT_EDITOR_SHIFT = 4,
  SHOPT_EDITOR_MASK = SHELL_EDITOR_OPTION_ALL << SHOPT_EDITOR_SHIFT,
  SHOPT_TRAITS = SHOPT_LAUNCH_ONLY | SHOPT_EDITOR_MASK,
};

static const struct {
  const char *name;
  uint8_t clean_state;
} shopt_options[] = {
    {"array_expand_once", SHELL_BASH_OPTION_UNKNOWN},
    {"assoc_expand_once", SHELL_BASH_OPTION_UNKNOWN},
    {"autocd", SHELL_BASH_OPTION_UNKNOWN},
    {"bash_source_fullpath", SHELL_BASH_OPTION_UNKNOWN},
    {"cdable_vars", SHELL_BASH_OPTION_UNKNOWN},
    {"cdspell", SHELL_BASH_OPTION_UNKNOWN},
    {"checkhash", SHELL_BASH_OPTION_UNKNOWN},
    {"checkjobs", SHELL_BASH_OPTION_UNKNOWN},
    {"checkwinsize", SHELL_BASH_OPTION_UNKNOWN},
    {"cmdhist", SHELL_BASH_OPTION_UNKNOWN},
    {"compat31", SHELL_BASH_OPTION_UNKNOWN},
    {"compat32", SHELL_BASH_OPTION_UNKNOWN},
    {"compat40", SHELL_BASH_OPTION_UNKNOWN},
    {"compat41", SHELL_BASH_OPTION_UNKNOWN},
    {"compat42", SHELL_BASH_OPTION_UNKNOWN},
    {"compat43", SHELL_BASH_OPTION_UNKNOWN},
    {"compat44", SHELL_BASH_OPTION_UNKNOWN},
    {"complete_fullquote", SHELL_BASH_OPTION_UNKNOWN},
    {"direxpand", SHELL_BASH_OPTION_UNKNOWN},
    {"dirspell", SHELL_BASH_OPTION_UNKNOWN},
    {"dotglob", SHELL_BASH_OPTION_UNKNOWN},
    {"execfail", SHELL_BASH_OPTION_UNKNOWN},
    {"expand_aliases", SHELL_BASH_OPTION_UNKNOWN},
    {"extdebug", SHELL_BASH_OPTION_UNKNOWN},
    {"extglob", SHELL_BASH_OPTION_UNKNOWN},
    {"extquote", SHELL_BASH_OPTION_UNKNOWN},
    {"failglob", SHELL_BASH_OPTION_OFF},
    {"force_fignore", SHELL_BASH_OPTION_UNKNOWN},
    {"globasciiranges", SHELL_BASH_OPTION_UNKNOWN},
    {"globskipdots", SHELL_BASH_OPTION_UNKNOWN},
    {"globstar", SHELL_BASH_OPTION_UNKNOWN},
    {"gnu_errfmt", SHELL_BASH_OPTION_UNKNOWN},
    {"histappend", SHELL_BASH_OPTION_UNKNOWN},
    {"histreedit", SHELL_BASH_OPTION_UNKNOWN |
                       (SHELL_EDITOR_HISTORY_REEDIT << SHOPT_EDITOR_SHIFT)},
    {"histverify", SHELL_BASH_OPTION_UNKNOWN |
                       (SHELL_EDITOR_HISTORY_VERIFY << SHOPT_EDITOR_SHIFT)},
    {"hostcomplete", SHELL_BASH_OPTION_UNKNOWN},
    {"huponexit", SHELL_BASH_OPTION_UNKNOWN},
    {"inherit_errexit", SHELL_BASH_OPTION_UNKNOWN},
    {"interactive_comments", SHELL_BASH_OPTION_UNKNOWN},
    {"lastpipe", SHELL_BASH_OPTION_UNKNOWN},
    {"lithist", SHELL_BASH_OPTION_UNKNOWN},
    {"localvar_inherit", SHELL_BASH_OPTION_UNKNOWN},
    {"localvar_unset", SHELL_BASH_OPTION_UNKNOWN},
    {"login_shell", SHELL_BASH_OPTION_OFF | SHOPT_LAUNCH_ONLY},
    {"mailwarn", SHELL_BASH_OPTION_UNKNOWN},
    {"no_empty_cmd_completion", SHELL_BASH_OPTION_UNKNOWN},
    {"nocaseglob", SHELL_BASH_OPTION_UNKNOWN},
    {"nocasematch", SHELL_BASH_OPTION_OFF},
    {"noexpand_translation", SHELL_BASH_OPTION_UNKNOWN},
    {"nullglob", SHELL_BASH_OPTION_OFF},
    {"patsub_replacement", SHELL_BASH_OPTION_UNKNOWN},
    {"progcomp", SHELL_BASH_OPTION_UNKNOWN},
    {"progcomp_alias", SHELL_BASH_OPTION_UNKNOWN},
    {"promptvars", SHELL_BASH_OPTION_UNKNOWN},
    {"restricted_shell", SHELL_BASH_OPTION_OFF | SHOPT_LAUNCH_ONLY},
    {"shift_verbose", SHELL_BASH_OPTION_UNKNOWN},
    {"sourcepath", SHELL_BASH_OPTION_UNKNOWN},
    {"varredir_close", SHELL_BASH_OPTION_UNKNOWN},
    {"xpg_echo", SHELL_BASH_OPTION_UNKNOWN},
};

static SHELL_NONNULL(1) shell_bash_option_state_t
    set_option_state(const char *name, size_t length) {
  for (size_t i = 0; i < sizeof(set_options) / sizeof(set_options[0]); ++i)
    if (set_options[i].name && strlen(set_options[i].name) == length &&
        !memcmp(set_options[i].name, name, length))
      return set_options[i].clean_state;
  return SHELL_BASH_OPTION_INVALID;
}

static SHELL_NONNULL(1) unsigned shopt_option_flags(const char *name,
                                                    size_t length) {
  size_t low = 0, high = sizeof(shopt_options) / sizeof(shopt_options[0]);
  while (low < high) {
    size_t mid = low + (high - low) / 2;
    const char *candidate = shopt_options[mid].name;
    size_t width = strlen(candidate);
    size_t common = length < width ? length : width;
    int order = memcmp(name, candidate, common);
    if (!order) {
      if (length == width)
        return shopt_options[mid].clean_state;
      order = length < width ? -1 : 1;
    }
    if (order < 0)
      high = mid;
    else
      low = mid + 1;
  }
  return SHELL_BASH_OPTION_INVALID;
}

shell_bash_option_state_t
shell_bash_option_state(const char *name, size_t length, bool set_namespace,
                        shell_bash_option_domain_t domain) {
  if (!length)
    return SHELL_BASH_OPTION_INVALID;
  shell_bash_option_state_t state =
      set_namespace ? set_option_state(name, length)
                    : shopt_option_flags(name, length) & ~SHOPT_TRAITS;
  if (state != SHELL_BASH_OPTION_INVALID &&
      domain == SHELL_BASH_OPTION_UNSPECIFIED)
    return SHELL_BASH_OPTION_UNKNOWN;
  return state;
}

shell_shopt_operand_fact_t
shell_shopt_operand_fact(const shell_shopt_word_t *word, unsigned flags) {
  if (word->length > sizeof(word->name))
    return (shell_shopt_operand_fact_t){.option_state =
                                            SHELL_BASH_OPTION_INVALID};
  unsigned option = flags & SHELL_SHOPT_SET_NAMESPACE
                        ? set_option_state(word->name, word->length)
                        : shopt_option_flags(word->name, word->length);
  return (shell_shopt_operand_fact_t){
      .option_state = option & ~SHOPT_TRAITS,
      .launch_only = (option & SHOPT_LAUNCH_ONLY) != 0,
      .editor_option = (option & SHOPT_EDITOR_MASK) >> SHOPT_EDITOR_SHIFT};
}

bool shell_bash_set_option_name(const char *name, size_t length) {
  return shell_bash_option_state(name, length, true,
                                 SHELL_BASH_OPTION_UNSPECIFIED) !=
         SHELL_BASH_OPTION_INVALID;
}

bool shell_bash_shopt_name(const char *name, size_t length) {
  return shell_bash_option_state(name, length, false,
                                 SHELL_BASH_OPTION_UNSPECIFIED) !=
         SHELL_BASH_OPTION_INVALID;
}

bool shell_set_word_byte(unsigned char byte, void *context) {
  shell_set_word_t *scan = context;
  bool known_short = false, change = false;
  for (size_t i = 0; i < sizeof(set_options) / sizeof(set_options[0]); i++) {
    uint32_t bit = UINT32_C(1) << i;
    if (set_options[i].short_option != 0 &&
        byte == set_options[i].short_option) {
      known_short = true;
      change =
          !shell_set_preserves_clean(scan->sign, set_options[i].clean_state);
    }
    /* Match payload bytes, never the name's terminator. An exhausted name
     * drops out before the next byte advances its candidate offset. */
    if ((scan->names & bit) != 0 &&
        (!set_options[i].name || set_options[i].name[scan->position] == '\0' ||
         byte != (unsigned char)set_options[i].name[scan->position]))
      scan->names &= ~bit;
  }
  scan->double_dash = scan->position == 1u && scan->sign == '-' && byte == '-';
  if (scan->position++ == 0) {
    scan->sign = byte == '-' || byte == '+' ? byte : 0;
    return true;
  }
  if (!scan->sign || !scan->valid)
    return true;
  if (byte == 'o')
    scan->selectors++;
  else if (known_short)
    scan->changes |= change;
  else
    scan->valid = false;
  return true;
}

shell_bash_option_state_t
shell_set_word_named_state(const shell_set_word_t *word) {
  for (size_t i = 0; i < sizeof(set_options) / sizeof(set_options[0]); i++) {
    uint32_t bit = UINT32_C(1) << i;
    if ((word->names & bit) != 0 && set_options[i].name &&
        set_options[i].name[word->position] == '\0')
      return set_options[i].clean_state;
  }
  return SHELL_BASH_OPTION_INVALID;
}

shell_set_scan_outcome_t shell_set_request_word(shell_set_request_t *request,
                                                const shell_set_word_t *word) {
  if (request->pending && !word->sign && word->position) {
    shell_bash_option_state_t state = shell_set_word_named_state(word);
    if (state == SHELL_BASH_OPTION_INVALID)
      return SHELL_SET_SCAN_FAILED;
    if (!shell_set_preserves_clean(request->sign, state))
      return SHELL_SET_SCAN_MUTATES;
    --request->pending;
    return request->invalid_cluster && !request->pending
               ? SHELL_SET_SCAN_FAILED
               : SHELL_SET_SCAN_OPTIONS;
  }
  if (request->invalid_cluster)
    return SHELL_SET_SCAN_FAILED;
  request->report |= request->pending != 0;
  if (!word->sign || (word->sign == '-' && word->position == 1u) ||
      word->double_dash)
    return SHELL_SET_SCAN_POSITIONAL;
  if (word->changes)
    return SHELL_SET_SCAN_MUTATES;
  request->pending = word->selectors;
  request->sign = word->sign;
  request->invalid_cluster = !word->valid;
  return request->invalid_cluster && !request->pending ? SHELL_SET_SCAN_FAILED
                                                       : SHELL_SET_SCAN_OPTIONS;
}

typedef enum {
  DECLARATION_ARRAY_NAME,
  DECLARATION_ARRAY_SUBSCRIPT,
  DECLARATION_ARRAY_COMPLETE,
  DECLARATION_ARRAY_PLUS,
  DECLARATION_ARRAY_VALUE,
  DECLARATION_ARRAY_OTHER,
} declaration_array_state_t;

typedef struct {
  declaration_array_state_t state;
  size_t subscript_depth;
  size_t skip;
  bool have_name;
} declaration_array_scan_t;

/* Declaration builtins interpret their operands after quote removal. This
 * scanner recognizes a complete static NAME[subscript] operand without
 * evaluating an expansion or allocating a temporary decoded word. */
static SHELL_NONNULL(2) bool declaration_array_emit(unsigned char byte,
                                                    void *context) {
  declaration_array_scan_t *scan = context;
  if (scan->state == DECLARATION_ARRAY_OTHER)
    return true;
  if (scan->skip != 0) {
    scan->skip--;
    return true;
  }

  switch (scan->state) {
  case DECLARATION_ARRAY_NAME:
    if (!scan->have_name) {
      if (!(shell_ascii_alpha(byte) || byte == '_')) {
        scan->state = DECLARATION_ARRAY_OTHER;
        return true;
      }
      scan->have_name = true;
      return true;
    }
    if (shell_ascii_alnum(byte) || byte == '_')
      return true;
    if (byte == '=') {
      scan->state = DECLARATION_ARRAY_OTHER;
      return true;
    }
    if (byte != '[') {
      scan->state = DECLARATION_ARRAY_OTHER;
      return true;
    }
    scan->state = DECLARATION_ARRAY_SUBSCRIPT;
    scan->subscript_depth = 1;
    return true;
  case DECLARATION_ARRAY_SUBSCRIPT:
    if (byte == '[') {
      scan->subscript_depth++;
    } else if (byte == ']' && --scan->subscript_depth == 0) {
      scan->state = DECLARATION_ARRAY_COMPLETE;
    }
    return true;
  case DECLARATION_ARRAY_COMPLETE:
    if (byte == '=') {
      scan->state = DECLARATION_ARRAY_VALUE;
      return true;
    }
    if (byte == '+') {
      scan->state = DECLARATION_ARRAY_PLUS;
      return true;
    }
    scan->state = DECLARATION_ARRAY_OTHER;
    return true;
  case DECLARATION_ARRAY_PLUS:
    if (byte == '=') {
      scan->state = DECLARATION_ARRAY_VALUE;
      return true;
    }
    scan->state = DECLARATION_ARRAY_OTHER;
    return true;
  case DECLARATION_ARRAY_VALUE:
    /* The declaration builtin has already recognized the array designator.
     * Its assigned value need not be parsed to reject the unsupported array
     * semantic without evaluating any runtime expansion. */
    return true;
  case DECLARATION_ARRAY_OTHER:
    return true;
  }
  return true;
}

static SHELL_NONNULL(1) bool word_has_array_designator_after(const char *input,
                                                             size_t length,
                                                             size_t skip) {
  declaration_array_scan_t scan = {
      .state = DECLARATION_ARRAY_NAME,
      .skip = skip,
  };
  bool in_single = false;
  bool in_double = false;
  for (size_t position = 0; position < length; position++) {
    char c = input[position];
    if (!in_single && !in_double && c == '$' &&
        shell_source_logical_next_is(input, length, position, '\'', NULL)) {
      size_t after = position;
      if (!shell_source_decode_ansi_c_word(input, length, &after,
                                           declaration_array_emit, &scan))
        return false;
      position = after - 1;
      continue;
    }
    if (c == '\\' && !in_single && position + 1 < length) {
      char next = input[++position];
      if (next == '\n')
        continue;
      if (in_double && next != '$' && next != '`' && next != '"' &&
          next != '\\')
        (void)declaration_array_emit('\\', &scan);
      (void)declaration_array_emit((unsigned char)next, &scan);
      continue;
    }
    if (c == '\'' && !in_double) {
      in_single = !in_single;
      continue;
    }
    if (c == '"' && !in_single) {
      in_double = !in_double;
      continue;
    }
    if (!in_single && c == '`') {
      size_t after = 0;
      if (!shell_source_skip_complete_quoted_text(input, length, position, c,
                                                  &after))
        return false;
      position = after - 1;
      continue;
    }
    size_t pid_after = 0;
    if (!in_single &&
        shell_source_skip_pid_parameter(input, length, position, &pid_after)) {
      position = pid_after - 1;
      continue;
    }
    if (!in_single && c == '$' &&
        shell_source_logical_next_is(input, length, position, '{', NULL)) {
      size_t after = 0;
      if (!shell_source_skip_parameter_expansion(input, length, position,
                                                 &after))
        return false;
      position = after - 1;
      continue;
    }
    size_t open = 0;
    if (!in_single && c == '$' &&
        shell_source_dollar_arithmetic_open(input, length, position, &open)) {
      size_t after = 0;
      if (!shell_source_skip_arithmetic_expansion(input, length, position,
                                                  &after))
        return false;
      position = after - 1;
      continue;
    }
    if (!in_single && c == '$' &&
        shell_source_dollar_parentheses_open(input, length, position, &open)) {
      size_t after = 0;
      if (!shell_source_find_balanced_parentheses(input, length, open, &after))
        return false;
      position = after - 1;
      continue;
    }
    if (!in_single && !in_double && (c == '<' || c == '>') &&
        shell_source_process_substitution_open(input, length, position,
                                               &open)) {
      size_t after = 0;
      if (!shell_source_find_balanced_parentheses(input, length, open, &after))
        return false;
      position = after - 1;
      continue;
    }
    (void)declaration_array_emit((unsigned char)c, &scan);
  }
  return scan.state == DECLARATION_ARRAY_COMPLETE ||
         scan.state == DECLARATION_ARRAY_VALUE;
}

/* token is a recognized heredoc in input's immutable span. Syntax completeness
 * belongs to the declaration probe; classify only its supported semantics. */
static SHELL_NONNULL(1, 3) bool heredoc_delimiter_has_unsupported_semantics(
    const char *input, size_t length, const shell_token_t *token,
    bool parenthesized_substitution) {
  size_t operator_position = 0;
  if (!heredoc_token_operator_position(token, &operator_position))
    return false;
  size_t delimiter = 0;
  if (!shell_source_match_logical_punctuation(input, length, operator_position,
                                              "<<", &delimiter))
    return false;
  shell_source_pending_heredoc_t pending = {0};
  if (!shell_source_parse_heredoc_delimiter(input, length, &delimiter,
                                            &pending))
    return false;
  if (shell_source_heredoc_word_has_unsupported_ansi_c(pending.word,
                                                       pending.word_length))
    return true;
  /* Bash print_comsub omits the separator before an unquoted delimiter. A
   * leading dash then becomes the <<- operator on the execution-time parse,
   * changing both the terminator and tab stripping. The resulting commands
   * cannot borrow the original body spans faithfully. Real quoting and an
   * already-strip-tabs operator preserve their original framing instead. */
  return parenthesized_substitution && !pending.strip_tabs &&
         pending.word[0] == '-' &&
         !shell_source_heredoc_delimiter_is_quoted(&pending);
}

/* Keep all current-shell builtin roles together.  A target reached through a
 * wrapper chain must receive exactly the same classification as a direct
 * command word; otherwise `command builtin shopt ...` could evade the
 * source-level semantic boundary. */
typedef struct {
  bool declaration;
  shell_builtin_declaration_t declaration_state;
  bool shopt;
  bool shopt_options_closed, shopt_usage;
  unsigned shopt_flags;
  bool set_builtin;
  shell_set_request_t set_request;
  bool printf_builtin;
  shell_builtin_printf_t printf_state;
  bool read_builtin;
  shell_builtin_read_t read;
  bool getopts_builtin;
  shell_builtin_getopts_t getopts;
  bool unset_builtin;
  shell_builtin_unset_t unset;
  bool wait_builtin;
  bool wait_options;
  bool wait_result_pending;
  shell_wait_result_state_t wait_result_state;
  unsigned wait_flags;
  bool registry_report;
  shell_builtin_registry_query_t registry;
  bool test_builtin;
  shell_builtin_test_t test;
  const char *test_command;
  shell_source_span_t test_words[SHELL_DEP_MAX_TOKENS];
  uint32_t test_word_count;
  bool test_word_overflow;
  shell_source_wrapper_state_t wrapper;
} semantic_builtin_state_t;

/* Finalize only after Bash's argument-count dispatch is known. Admission uses
 * the compact recognizer; graph observers retain one compiled program and its
 * actual lookup targets for later snapshots. Source-only callers need neither.
 */
static SHELL_NONNULL(1, 2) bool semantic_finish_builtin(
    semantic_builtin_state_t *state, const char *input) {
  if (state->wait_result_pending &&
      shell_wait_result_incomplete(state->wait_result_state))
    return true;
  if (state->registry_report &&
      !shell_builtin_registry_query_complete(&state->registry))
    return true;
  if (!state->test_builtin)
    return false;
  if (shell_builtin_test_unsupported(&state->test))
    return true;
  if (!semantic_test_observer && !semantic_variable_observer)
    return false;
  if (state->test_word_overflow) {
    semantic_inventory_truncated = true;
    return false;
  }
  size_t mark = shell_source_scratch_mark();
  shell_test_value_t *words = shell_source_scratch_take_array(
      state->test_word_count, sizeof(*words), _Alignof(shell_test_value_t));
  if (!words)
    goto failed;
  for (uint32_t i = 0; i < state->test_word_count; ++i)
    if (!shell_test_prepare_value(input + state->test_words[i].start,
                                  state->test_words[i].length, words + i))
      goto failed;
  shell_test_program_t program;
  if (!shell_test_compile(words, state->test_word_count, state->test.bracket,
                          &program, semantic_option_domain))
    goto failed;
  if (state->test.count > 4 && state->test.phase == SHELL_TEST_ERROR &&
      !state->test.alternatives.active)
    shell_test_prove_error(&program);
  if (semantic_test_observer)
    semantic_test_observer(state->test_command, &program,
                           semantic_token_context);
  if (semantic_variable_observer)
    shell_test_observe_presence(&program, semantic_variable_observer,
                                semantic_token_context);
  return false;

failed:
  /* No observer has borrowed the prepared words yet. */
  shell_source_scratch_release(mark);
  return false;
}

/* token borrows the required immutable input span; state is required writable
 * scanner-local storage, replaced by this command's builtin classification. */
static SHELL_NONNULL(1, 3, 4) bool semantic_set_builtin_target(
    const char *input, size_t input_length, const shell_token_t *token,
    semantic_builtin_state_t *state) {
  *state = (semantic_builtin_state_t){0};
  if (token_is_unmodeled_current_shell_builtin(input, input_length, token))
    return true;
  shell_source_builtin_kind_t kind =
      token_static_builtin_kind(input, input_length, token);
  state->registry_report = shell_source_registry_builtin(kind);
  state->registry.kind = kind;
  state->declaration = kind == SHELL_SOURCE_BUILTIN_DECLARE ||
                       kind == SHELL_SOURCE_BUILTIN_TYPESET ||
                       kind == SHELL_SOURCE_BUILTIN_LOCAL ||
                       kind == SHELL_SOURCE_BUILTIN_READONLY ||
                       kind == SHELL_SOURCE_BUILTIN_EXPORT;
  state->declaration_state = (shell_builtin_declaration_t){
      .kind = kind,
      .options = true,
      .promotes_prefix = kind == SHELL_SOURCE_BUILTIN_EXPORT};
  state->shopt = kind == SHELL_SOURCE_BUILTIN_SHOPT;
  state->set_builtin = kind == SHELL_SOURCE_BUILTIN_SET;
  state->printf_builtin = kind == SHELL_SOURCE_BUILTIN_PRINTF;
  state->read_builtin = kind == SHELL_SOURCE_BUILTIN_READ;
  state->read.writing = SHELL_READ_OPTIONS;
  if (state->read_builtin && semantic_read_fd_observer)
    semantic_read_fd_observer(input + token->position, 0, 3, NULL, 0, false,
                              semantic_token_context);
  state->getopts_builtin = kind == SHELL_SOURCE_BUILTIN_GETOPTS;
  state->getopts.phases = SHELL_GETOPTS_OPTIONS;
  state->unset_builtin = kind == SHELL_SOURCE_BUILTIN_UNSET;
  state->unset.options = true;
  state->wait_builtin = kind == SHELL_SOURCE_BUILTIN_WAIT;
  state->wait_options = state->wait_builtin;
  state->wait_result_pending = false;
  state->wait_result_state = SHELL_WAIT_RESULT_NAME;
  state->wait_flags = 0;
  state->test_builtin =
      kind == SHELL_SOURCE_BUILTIN_TEST || kind == SHELL_SOURCE_BUILTIN_BRACKET;
  state->test.bracket = kind == SHELL_SOURCE_BUILTIN_BRACKET;
  state->test_command = input + token->position;
  return false;
}

typedef enum {
  SEMANTIC_TASK_COMMAND,
  SEMANTIC_TASK_EXPANSION,
} semantic_task_kind_t;

typedef struct semantic_task {
  struct semantic_task *parent;
  shell_source_stack_mark_t mark;
  semantic_task_kind_t kind;
  size_t depth;
  bool child_unsupported, unsupported;
} semantic_task_t;

typedef struct {
  semantic_task_t task;
  const char *input;
  size_t length;
  shell_source_substitution_scan_t scan;
  bool case_selector;
} semantic_expansion_task_t;

typedef enum {
  SEMANTIC_COMMAND_SCAN,
  SEMANTIC_COMMAND_CONDITIONAL_OPERAND,
  SEMANTIC_COMMAND_CASE_SELECTOR,
  SEMANTIC_COMMAND_WORD,
  SEMANTIC_COMMAND_REDIRECT_WORD,
  SEMANTIC_COMMAND_HEREDOC_BODY,
} semantic_command_phase_t;

typedef struct {
  const char *text;
  size_t length;
} semantic_heredoc_body_t;

typedef struct {
  semantic_task_t task;
  const char *input;
  size_t input_length;
  shell_source_scope_t previous_scope;
  shell_tokenizer_state_t state;
  semantic_builtin_state_t builtin;
  semantic_pipeline_prefix_t pipeline_prefix;
  semantic_pipeline_prefix_t compound_prefixes[SHELL_MAX_GROUPS];
  uint32_t case_depth[SHELL_MAX_GROUPS];
  shell_token_t token;
  shell_token_regions_t *conditional_regions;
  semantic_heredoc_body_t *heredoc_bodies;
  shell_source_case_header_t case_header;
  shell_source_stack_mark_t temporary_mark;
  size_t redirect_operand_end, semantic_word_end, expansion_word_end;
  size_t heredoc_sequence_after;
  uint32_t compound_depth, case_count, case_group_cursor;
  unsigned conditional_operand, heredoc_body, heredoc_body_count;
  semantic_command_phase_t phase;
  bool parenthesized_substitution, initialized, command_start, compound_end;
  bool awaiting_command, integer_assignment, terminal_empty_time, case_pending;
  bool case_body, list_operator, reserved_word_position, word_token;
} semantic_command_task_t;

typedef enum {
  SEMANTIC_TASK_DONE,
  SEMANTIC_TASK_UNMODELED,
  SEMANTIC_TASK_YIELD,
} semantic_task_step_t;

static semantic_task_step_t
semantic_command_step(semantic_command_task_t *command,
                      semantic_task_t **current) SHELL_NONNULL(1, 2);

static bool semantic_push_command(semantic_task_t **current,
                                  semantic_task_t *parent, const char *input,
                                  size_t length, bool parenthesized,
                                  size_t depth) {
  if (depth > SHELL_SOURCE_MAX_EXECUTABLE_NESTING) {
    semantic_needs_grammar = true;
    parent->child_unsupported = true;
    return false;
  }
  shell_source_stack_mark_t mark = shell_source_stack_mark();
  semantic_command_task_t *command = shell_source_stack_push(
      sizeof(*command), _Alignof(semantic_command_task_t));
  if (!command)
    return false;
  *command = (semantic_command_task_t){
      .task = {.parent = parent,
               .mark = mark,
               .kind = SEMANTIC_TASK_COMMAND,
               .depth = depth},
      .input = input,
      .input_length = length,
      .parenthesized_substitution = parenthesized,
      .command_start = true,
      .pipeline_prefix = semantic_pipeline_prefix_initial(),
  };
  *current = &command->task;
  return true;
}

static bool semantic_push_expansion(semantic_task_t **current,
                                    semantic_command_task_t *parent,
                                    const char *input, size_t length,
                                    bool heredoc, bool case_selector) {
  shell_source_stack_mark_t mark = shell_source_stack_mark();
  semantic_expansion_task_t *expansion = shell_source_stack_push(
      sizeof(*expansion), _Alignof(semantic_expansion_task_t));
  if (!expansion)
    return false;
  *expansion = (semantic_expansion_task_t){
      .task = {.parent = &parent->task,
               .mark = mark,
               .kind = SEMANTIC_TASK_EXPANSION,
               .depth = parent->task.depth},
      .input = input,
      .length = length,
      .scan = {.scope = {.heredoc = heredoc, .suppress_process = heredoc}},
      .case_selector = case_selector,
  };
  *current = &expansion->task;
  return true;
}

/* Unlike unquoted argv, an ordinary assignment RHS does not perform field
 * splitting or pathname expansion. Recognize only one exact slot read into a
 * plain scalar; append, subscript writes and special names are distinct. */
static SHELL_NONNULL(1) bool semantic_match_slot_assignment(const char *word,
                                                            size_t length) {
  shell_source_assignment_word_t assignment;
  if (!shell_source_parse_scalar_assignment_word(word, length, &assignment) ||
      assignment.append ||
      !shell_builtin_plain_scalar_name(word, assignment.name_end))
    return false;
  const char *value = word + assignment.equals + 1u;
  size_t width = length - assignment.equals - 1u;
  unsigned slot;
  return shell_word_bare_match_reference(value, width, &slot) ||
         shell_word_quoted_match_reference(value, width, &slot);
}

static semantic_task_step_t
semantic_command_expand(semantic_command_task_t *command,
                        semantic_task_t **current, const char *input,
                        size_t length, bool heredoc, bool case_selector,
                        semantic_command_phase_t continuation) {
  command->phase = continuation;
  command->task.child_unsupported = false;
  if (!semantic_push_expansion(current, command, input, length, heredoc,
                               case_selector)) {
    /* Traversal storage that could not be allocated leaves the operand
     * unproven. The failure flag stays with the enclosing operation, which
     * reports it as a resource failure; this classifier fails closed here
     * instead of reporting supported semantics for an unexamined operand. */
    command->task.unsupported = true;
    return SEMANTIC_TASK_DONE;
  }
  return SEMANTIC_TASK_YIELD;
}

typedef enum {
  SEMANTIC_HEREDOC_READY,
  /* More documents than this classifier retains: the grammar walk decides. */
  SEMANTIC_HEREDOC_DEFERRED,
  SEMANTIC_HEREDOC_FAILED,
} semantic_heredoc_status_t;

typedef struct {
  semantic_heredoc_body_t *bodies;
  unsigned count, capacity;
  bool overflow;
} semantic_heredoc_collection_t;

static bool semantic_collect_heredoc_body(const char *input, size_t body_start,
                                          size_t body_length,
                                          bool delimiter_quoted,
                                          void *context) {
  semantic_heredoc_collection_t *collection = context;
  if (delimiter_quoted)
    return true;
  if (collection->count == collection->capacity) {
    collection->overflow = true;
    return false;
  }
  collection->bodies[collection->count++] = (semantic_heredoc_body_t){
      .text = input + body_start,
      .length = body_length,
  };
  return true;
}

static semantic_heredoc_status_t
semantic_command_collect_heredocs(semantic_command_task_t *command,
                                  bool prefix_open) {
  size_t operator_position = 0;
  if (!heredoc_token_operator_position(&command->token, &operator_position))
    return SEMANTIC_HEREDOC_READY;
  command->temporary_mark = shell_source_stack_mark();
  command->heredoc_bodies = shell_source_stack_push(
      SHELL_MAX_SUBCOMMANDS * sizeof(*command->heredoc_bodies),
      _Alignof(semantic_heredoc_body_t));
  if (!command->heredoc_bodies)
    return SEMANTIC_HEREDOC_FAILED;
  semantic_heredoc_collection_t collection = {
      .bodies = command->heredoc_bodies,
      .capacity = SHELL_MAX_SUBCOMMANDS,
  };
  bool complete = false;
  size_t after = command->input_length;
  (void)shell_source_visit_heredoc_sequence(
      command->input, command->input_length, operator_position, prefix_open,
      semantic_collect_heredoc_body, &collection, false, &after, &complete);
  if (collection.overflow) {
    semantic_needs_grammar = true;
    shell_source_stack_rewind(command->temporary_mark);
    command->heredoc_bodies = NULL;
    return SEMANTIC_HEREDOC_DEFERRED;
  }
  command->heredoc_sequence_after = after;
  command->heredoc_body = 0;
  command->heredoc_body_count = collection.count;
  if (!collection.count) {
    shell_source_stack_rewind(command->temporary_mark);
    command->heredoc_bodies = NULL;
  }
  return SEMANTIC_HEREDOC_READY;
}

static semantic_task_step_t
semantic_expansion_step(semantic_expansion_task_t *expansion,
                        semantic_task_t **current) {
  if (expansion->task.child_unsupported) {
    expansion->task.unsupported = true;
    return SEMANTIC_TASK_DONE;
  }
  size_t start, after;
  shell_source_substitution_kind_t kind;
  shell_source_scan_status_t status;
  while ((status = shell_source_next_word_expansion(
              expansion->input, expansion->length, &expansion->scan, &start,
              &after, &kind)) == SHELL_SOURCE_SCAN_FOUND) {
    /* A legacy body's escape layer is removed before its nested parse. Raw
     * borrowed spans cannot describe that logical source, so do not classify
     * or validate the raw body as though it were an ordinary command list. */
    if (expansion->scan.has_backtick_escapes) {
      expansion->task.unsupported = true;
      return SEMANTIC_TASK_DONE;
    }
    if (semantic_process_observer &&
        (kind == SHELL_SOURCE_SUBST_PROCESS_INPUT ||
         kind == SHELL_SOURCE_SUBST_PROCESS_OUTPUT))
      semantic_process_observer(expansion->input + start, after - start,
                                semantic_token_context);
    if (kind == SHELL_SOURCE_EXPANSION_SUBSTRING) {
      if (substring_has_unsupported_semantics(expansion->input + start,
                                              after - start)) {
        expansion->task.unsupported = true;
        return SEMANTIC_TASK_DONE;
      }
      continue;
    }
    size_t content_start = start + 1;
    if (kind == SHELL_SOURCE_EXPANSION_ARITHMETIC) {
      size_t open = 0;
      if (!shell_source_dollar_arithmetic_open(
              expansion->input, expansion->length, start, &open) ||
          shell_source_resource_error() != SHELL_OK ||
          after > expansion->length || after < 3 || open >= after - 2) {
        expansion->task.unsupported = true;
        return SEMANTIC_TASK_DONE;
      }
      content_start = open + 1;
      /* The outer arithmetic scope owns nested math. The literal grammar
       * parses nested expansions once on its own forward cursor. */
      size_t close = after - 2;
      while (close > content_start && expansion->input[close] != ')')
        close--;
      if (arithmetic_has_unsupported_semantics(expansion->input + content_start,
                                               close - content_start) &&
          !(semantic_arithmetic_observer &&
            semantic_arithmetic_observer(expansion->input + start,
                                         after - start,
                                         semantic_printf_target_context))) {
        expansion->task.unsupported = true;
        return SEMANTIC_TASK_DONE;
      }
      continue;
    }
    size_t content_length;
    if (!shell_source_executable_body_span(expansion->input, expansion->length,
                                           start, after, kind, &content_start,
                                           &content_length)) {
      expansion->task.unsupported = true;
      return SEMANTIC_TASK_DONE;
    }
    expansion->task.child_unsupported = false;
    if (!semantic_push_command(current, &expansion->task,
                               expansion->input + content_start, content_length,
                               kind != SHELL_SOURCE_SUBST_BACKTICK,
                               expansion->task.depth + 1)) {
      /* The nesting limit reports through child_unsupported and a failed
       * frame allocation proves nothing. Neither leaves the child supported. */
      expansion->task.unsupported = true;
      return SEMANTIC_TASK_DONE;
    }
    return SEMANTIC_TASK_YIELD;
  }
  expansion->task.unsupported =
      status == SHELL_SOURCE_SCAN_UNSUPPORTED || expansion->scan.has_arrays ||
      (expansion->case_selector && expansion->scan.has_list_parameter) ||
      expansion->scan.has_locale_quote || expansion->scan.has_ansi_nul ||
      expansion->scan.has_ansi_locale || expansion->scan.has_parameter_write ||
      expansion->scan.has_parameter_reevaluation;
  return SEMANTIC_TASK_DONE;
}

static shell_semantic_result_t semantic_run(semantic_task_t *root) {
  semantic_task_t *current = root;
  /* A rejected child stops its enclosing expansion. Preserve the reason
   * while unwinding each task and restoring its source scope. */
  bool unmodeled = false;
  for (;;) {
    semantic_task_step_t step =
        current->kind == SEMANTIC_TASK_COMMAND
            ? semantic_command_step((semantic_command_task_t *)current,
                                    &current)
            : semantic_expansion_step((semantic_expansion_task_t *)current,
                                      &current);
    if (step == SEMANTIC_TASK_YIELD)
      continue;
    semantic_task_t *completed = current;
    semantic_task_t *parent = completed->parent;
    unmodeled |= step == SEMANTIC_TASK_UNMODELED;
    bool result = completed->unsupported || unmodeled;
    if (completed->kind == SEMANTIC_TASK_COMMAND) {
      semantic_command_task_t *command = (semantic_command_task_t *)completed;
      if (command->initialized)
        shell_source_scope_end(command->previous_scope);
    }
    shell_source_stack_mark_t mark = completed->mark;
    shell_source_stack_rewind(mark);
    current = parent;
    if (!parent) {
      if (unmodeled)
        return SHELL_SEMANTIC_UNMODELED;
      return result ? SHELL_SEMANTIC_UNSUPPORTED : SHELL_SEMANTIC_OK;
    }
    parent->child_unsupported = result;
  }
}

static shell_semantic_result_t
semantic_classify(const char *input, size_t input_length,
                  bool parenthesized_substitution) {
  if (!input)
    return SHELL_SEMANTIC_UNSUPPORTED;
  semantic_task_t *root = NULL;
  /* The root task's storage is as indispensable as any nested frame. */
  if (!semantic_push_command(&root, NULL, input, input_length,
                             parenthesized_substitution, 0))
    return SHELL_SEMANTIC_UNSUPPORTED;
  return semantic_run(root);
}

static semantic_task_step_t
semantic_command_step(semantic_command_task_t *command,
                      semantic_task_t **current) {
#define input command->input
#define input_length command->input_length
#define parenthesized_substitution command->parenthesized_substitution
#define state command->state
#define builtin command->builtin
#define command_start command->command_start
#define compound_end command->compound_end
#define awaiting_command command->awaiting_command
#define integer_assignment command->integer_assignment
#define pipeline_prefix command->pipeline_prefix
#define redirect_operand_end command->redirect_operand_end
#define semantic_word_end command->semantic_word_end
#define expansion_word_end command->expansion_word_end
#define heredoc_sequence_after command->heredoc_sequence_after
#define terminal_empty_time command->terminal_empty_time
#define compound_prefixes command->compound_prefixes
#define compound_depth command->compound_depth
#define case_depth command->case_depth
#define case_count command->case_count
#define case_group_cursor command->case_group_cursor
#define case_pending command->case_pending
#define token command->token
#define case_body command->case_body
#define list_operator command->list_operator
#define reserved_word_position command->reserved_word_position
#define word_token command->word_token
#define SEMANTIC_COMMAND_DONE(value)                                           \
  do {                                                                         \
    command->task.unsupported = (value);                                       \
    return SEMANTIC_TASK_DONE;                                                 \
  } while (0)
  (void)current;
  if (!command->initialized) {
    command->previous_scope = shell_source_scope_begin(input, input_length);
    command->initialized = true;
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
    shellsplit_test_metadata_charge(SHELLSPLIT_TEST_WORK_SEMANTIC_BODIES);
#endif
    /* This helper classifies valid shell source. Let each public adapter keep
     * its established EINPUT result for raw control bytes or other invalid
     * source rather than relabelling them as unsupported semantics. */
    if (!shell_tokenizer_init(&state, input, input_length, NULL))
      SEMANTIC_COMMAND_DONE(false);
  }
  for (;;) {
    switch (command->phase) {
    case SEMANTIC_COMMAND_CONDITIONAL_OPERAND:
      if (command->task.child_unsupported)
        SEMANTIC_COMMAND_DONE(true);
      if (++command->conditional_operand <
          command->conditional_regions->count) {
        shell_token_region_t *region =
            &command->conditional_regions
                 ->regions[command->conditional_operand];
        return semantic_command_expand(command, current, region->text,
                                       region->length, false, false,
                                       SEMANTIC_COMMAND_CONDITIONAL_OPERAND);
      }
      shell_source_stack_rewind(command->temporary_mark);
      command->conditional_regions = NULL;
      command->phase = SEMANTIC_COMMAND_SCAN;
      command_start = false;
      compound_end = true;
      pipeline_prefix.scanned = pipeline_prefix.has_stage = true;
      continue;
    case SEMANTIC_COMMAND_CASE_SELECTOR:
      if (command->task.child_unsupported)
        SEMANTIC_COMMAND_DONE(true);
      command->phase = SEMANTIC_COMMAND_SCAN;
      case_depth[case_count++] = compound_depth;
      case_pending = true;
      shell_tokenizer_case_boundary(&state, command->case_header.end, true);
      continue;
    case SEMANTIC_COMMAND_WORD:
    case SEMANTIC_COMMAND_REDIRECT_WORD:
      if (command->task.child_unsupported)
        SEMANTIC_COMMAND_DONE(true);
      command->phase = SEMANTIC_COMMAND_SCAN;
      goto semantic_after_word_expansion;
    case SEMANTIC_COMMAND_HEREDOC_BODY:
      if (command->task.child_unsupported)
        SEMANTIC_COMMAND_DONE(true);
      if (++command->heredoc_body < command->heredoc_body_count) {
        semantic_heredoc_body_t *body =
            &command->heredoc_bodies[command->heredoc_body];
        return semantic_command_expand(command, current, body->text,
                                       body->length, true, false,
                                       SEMANTIC_COMMAND_HEREDOC_BODY);
      }
      shell_source_stack_rewind(command->temporary_mark);
      command->heredoc_bodies = NULL;
      command->phase = SEMANTIC_COMMAND_SCAN;
      goto semantic_after_heredoc_sequence;
    case SEMANTIC_COMMAND_SCAN:
      break;
    }
    if (case_pending && state.position < input_length) {
      size_t start = shell_source_skip_inline_continuations(input, input_length,
                                                            state.position);
      bool awaits_document = state.pending_heredoc_count &&
                             start < input_length &&
                             (input[start] == '\n' || input[start] == '#');
      if (!awaits_document) {
        shell_source_case_arm_t arm;
        shell_source_case_arm_boundary_t boundary =
            shell_source_case_arm_boundary(input, input_length, start, &arm);
        if (boundary <= SHELL_SOURCE_CASE_ARM_INCOMPLETE)
          SEMANTIC_COMMAND_DONE(true);
        bool body = boundary == SHELL_SOURCE_CASE_ARM_BODY;
        if (body) {
          shell_case_match_t match = shell_case_clause_match(
              input, arm.patterns_start, arm.end, NULL, 0);
          if (match == SHELL_CASE_MATCH_LIMIT) {
            semantic_inventory_truncated = true;
            SEMANTIC_COMMAND_DONE(false);
          }
          if (match == SHELL_CASE_UNSUPPORTED_PATTERN)
            SEMANTIC_COMMAND_DONE(true);
        }
        if (!body)
          case_count--;
        case_pending = false;
        shell_tokenizer_case_boundary(&state, arm.end, body);
        command_start = body;
        compound_end = !body;
        awaiting_command = false;
        pipeline_prefix = semantic_pipeline_prefix_initial();
        pipeline_prefix.has_stage = !body;
        builtin = (semantic_builtin_state_t){0};
        semantic_word_end = expansion_word_end = 0;
        continue;
      }
    }
    if (!shell_tokenizer_next_unstructured(&state, &token))
      break;
    if (semantic_token_observer)
      semantic_token_observer(&token, semantic_token_context);
    if (shell_source_is_escaped_line_ending(input, token.position,
                                            token.position + token.length))
      continue;
    if (token.type == SHELL_TOKEN_CONDITIONAL_COMMAND) {
      shell_conditional_t condition =
          shell_conditional_parse(input, input_length, token.position);
      if (condition.frame != SHELL_CONDITIONAL_COMPLETE) {
        semantic_needs_grammar =
            condition.frame != SHELL_CONDITIONAL_UNSUPPORTED;
        SEMANTIC_COMMAND_DONE(true);
      }
      if (shell_conditional_operands_unsupported(input, &condition))
        SEMANTIC_COMMAND_DONE(true);
      for (unsigned i = 0; semantic_variable_observer && i < condition.count;
           ++i) {
        const shell_condition_node_t *node = &condition.nodes[i];
        if (node->operation == SHELL_CONDITION_PRIMARY &&
            node->primary.predicate == SHELL_CONDITIONAL_VARIABLE_SET) {
          shell_test_value_t value;
          if (shell_test_prepare_value(input + node->primary.operands[0],
                                       node->primary.operand_lengths[0],
                                       &value))
            semantic_variable_observer(value.value, value.value_length,
                                       semantic_token_context);
        }
      }
      command->temporary_mark = shell_source_stack_mark();
      command->conditional_regions =
          shell_source_stack_push(sizeof(*command->conditional_regions),
                                  _Alignof(shell_token_regions_t));
      if (!command->conditional_regions)
        /* Unproven operands are not supported operands. */
        SEMANTIC_COMMAND_DONE(true);
      *command->conditional_regions =
          shell_conditional_regions(input, &condition);
      command->conditional_operand = 0;
      if (command->conditional_regions->count) {
        shell_token_region_t *region =
            &command->conditional_regions->regions[0];
        return semantic_command_expand(command, current, region->text,
                                       region->length, false, false,
                                       SEMANTIC_COMMAND_CONDITIONAL_OPERAND);
      }
      shell_source_stack_rewind(command->temporary_mark);
      command->conditional_regions = NULL;
      command_start = false;
      compound_end = true;
      pipeline_prefix.scanned = pipeline_prefix.has_stage = true;
      continue;
    }
    if (token.type == SHELL_TOKEN_ARITHMETIC_COMMAND) {
      if (state.in_arithmetic) {
        semantic_needs_grammar = true;
        SEMANTIC_COMMAND_DONE(true);
      }
      const char *content;
      size_t content_length;
      shell_tokenizer_arithmetic_content(&token, true, &content,
                                         &content_length);
      if (!shell_arithmetic_analyze_command(content, content_length)
               .supported &&
          !(semantic_arithmetic_observer &&
            semantic_arithmetic_observer(token.start, token.length,
                                         semantic_printf_target_context)))
        SEMANTIC_COMMAND_DONE(true);
      command_start = false;
      compound_end = true;
      pipeline_prefix.scanned = true;
      pipeline_prefix.has_stage = true;
      continue;
    }
    case_body = case_count && case_depth[case_count - 1] == compound_depth;
    if (shell_token_type_is_case_terminator(token.type)) {
      if (!case_body || integer_assignment ||
          semantic_finish_builtin(&builtin, input))
        SEMANTIC_COMMAND_DONE(true);
      /* An empty timed stage in this arm cannot be terminal in the enclosing
       * substitution once the arm's explicit terminator has been read. */
      terminal_empty_time = false;
      case_pending = true;
      integer_assignment = false;
      continue;
    }
    /* Continuation LF does not begin a new pipeline stage. The lexical
     * iterator independently retains Bash's time-keyword history; the list
     * boundary rejects a reserved time where only a stage is permitted. */
    if (command_start && !pipeline_prefix.scanned &&
        !pipeline_prefix.has_stage && token.type == SHELL_TOKEN_SEMICOLON &&
        (token.start[0] == '\n'))
      continue;
    list_operator =
        token.type == SHELL_TOKEN_PIPE || token.type == SHELL_TOKEN_PIPE_BOTH ||
        token.type == SHELL_TOKEN_SEMICOLON || token.type == SHELL_TOKEN_AND ||
        token.type == SHELL_TOKEN_OR || token.type == SHELL_TOKEN_BACKGROUND;
    if (parenthesized_substitution &&
        (token.type == SHELL_TOKEN_SUBSHELL_END ||
         (token.type == SHELL_TOKEN_GROUP_END && token.start[0] == ')')) &&
        (terminal_empty_time || (command_start && pipeline_prefix.has_time &&
                                 !pipeline_prefix.has_stage)))
      SEMANTIC_COMMAND_DONE(true);
    if (parenthesized_substitution && command_start && list_operator &&
        pipeline_prefix.has_time && !pipeline_prefix.has_stage)
      terminal_empty_time = token.type != SHELL_TOKEN_BACKGROUND;
    else if (!list_operator)
      terminal_empty_time = false;
    if (command_start && semantic_token_is_pipeline_prefix(
                             input, input_length, &token, &pipeline_prefix))
      continue;
    /* An assignment or redirect leaves argv[0] pending, but commits a simple
     * command: a later `if`, `then`, or `[[` is an executable word, not
     * reserved syntax. Reuse the first-stage fact instead of conflating the two
     * roles. */
    reserved_word_position = command_start && !pipeline_prefix.has_stage;
    if (command_start && !list_operator)
      pipeline_prefix.has_stage = true;
    if (semantic_case_parse && control_token_is_word(&token) &&
        (reserved_word_position || (case_body && compound_end)) &&
        token.position >= redirect_operand_end) {
      size_t after;
      if (case_body &&
          shell_source_match_plain_word(input, input_length, token.position,
                                        "esac", 4, &after) &&
          after == token.position + token.length) {
        if (integer_assignment || semantic_finish_builtin(&builtin, input))
          SEMANTIC_COMMAND_DONE(true);
        case_count--;
        shell_tokenizer_case_boundary(&state, after, false);
        command_start = false;
        compound_end = true;
        awaiting_command = false;
        builtin = (semantic_builtin_state_t){0};
        semantic_word_end = expansion_word_end = 0;
        continue;
      }
      if (reserved_word_position &&
          shell_source_match_plain_word(input, input_length, token.position,
                                        "case", 4, &after) &&
          after == token.position + token.length) {
        if (input == semantic_case_source) {
          while (case_group_cursor < semantic_case_parse->group_count &&
                 semantic_case_parse->groups[case_group_cursor].start <
                     token.position)
            case_group_cursor++;
          bool represented =
              case_group_cursor < semantic_case_parse->group_count &&
              semantic_case_parse->groups[case_group_cursor].start ==
                  token.position &&
              semantic_case_parse->groups[case_group_cursor].kind ==
                  SHELL_GROUP_CASE;
          if (!represented &&
              !(semantic_case_parse->status & SHELL_STATUS_TRUNCATED))
            SEMANTIC_COMMAND_DONE(true);
          if (!represented)
            semantic_inventory_truncated = true;
        }
        shell_source_case_header_t header;
        if (case_count == SHELL_MAX_GROUPS ||
            shell_tokenizer_case_header(&state, after, &header) !=
                SHELL_SOURCE_CASE_COMPLETE)
          SEMANTIC_COMMAND_DONE(true);
        command->case_header = header;
        return semantic_command_expand(
            command, current, input + header.selector_start,
            header.selector_end - header.selector_start, false, true,
            SEMANTIC_COMMAND_CASE_SELECTOR);
      }
    }
    /* A heredoc delimiter undergoes quote removal only. Its parameter-like
     * spelling is literal and must not be mistaken for an executable word
     * expansion; its body is inspected below with heredoc-specific rules. */
    word_token = control_token_is_word(&token) ||
                 token.type == SHELL_TOKEN_VARIABLE ||
                 token.type == SHELL_TOKEN_VARIABLE_QUOTED ||
                 token.type == SHELL_TOKEN_SPECIAL_VAR ||
                 token.type == SHELL_TOKEN_SUBSHELL ||
                 token.type == SHELL_TOKEN_ARITHMETIC ||
                 token.type == SHELL_TOKEN_PROCESS_SUB ||
                 token.type == SHELL_TOKEN_PIPE_NEGATE ||
                 token.type == SHELL_TOKEN_PIPE_TIME ||
                 token.type == SHELL_TOKEN_PIPE_TIME_OPTION;
    if (word_token && token.position >= expansion_word_end) {
      /* Classify the complete word, not separate $/quote fragments. Nested
       * executable bodies own their quote/comment state in the shared scoped
       * expansion stream. Keep visiting every lexical fragment for observers,
       * but never rescan a suffix with a fabricated fresh quote context. */
      if (!shell_source_skip_complete_shell_word(
              input, input_length, token.position, &expansion_word_end))
        /* Syntax validation owns incomplete words. */
        SEMANTIC_COMMAND_DONE(false);
      /* An adjacent array-element redirector is not a glob argument plus
       * a default-descriptor redirect. Reject before projecting argv or I/O
       * effects; array-valued descriptor allocation is not modeled. */
      if (shell_source_array_fd_word(input, input_length, token.position,
                                     expansion_word_end))
        SEMANTIC_COMMAND_DONE(true);
      /* A complete quoted capture reference is exactly one argv data word.
       * Do not give the exception to head dispatch, redirect operands,
       * defaults, concatenations, or the general array expansion scanner. */
      if (command_start && !awaiting_command &&
          token.position >= redirect_operand_end &&
          semantic_match_slot_assignment(input + token.position,
                                         expansion_word_end - token.position))
        goto semantic_after_word_expansion;
      if (!command_start && !awaiting_command && !compound_end &&
          token.position >= redirect_operand_end && semantic_array_word &&
          semantic_array_word(input + token.position,
                              expansion_word_end - token.position,
                              semantic_printf_target_context))
        goto semantic_after_word_expansion;
      unsigned capture_slot;
      if (!command_start && !awaiting_command && !compound_end &&
          token.position >= redirect_operand_end &&
          shell_word_quoted_match_reference(input + token.position,
                                            expansion_word_end - token.position,
                                            &capture_slot))
        goto semantic_after_word_expansion;
      return semantic_command_expand(command, current, input + token.position,
                                     expansion_word_end - token.position, false,
                                     false, SEMANTIC_COMMAND_WORD);
    } else if (shell_token_type_is_redirection(token.type) &&
               token.type != SHELL_TOKEN_HEREDOC) {
      /* Descriptor duplication tokens can own their complete operand. */
      return semantic_command_expand(command, current, token.start,
                                     token.length, false, false,
                                     SEMANTIC_COMMAND_REDIRECT_WORD);
    }
  semantic_after_word_expansion:
    if (token.type == SHELL_TOKEN_HEREDOC &&
        heredoc_delimiter_has_unsupported_semantics(input, input_length, &token,
                                                    parenthesized_substitution))
      SEMANTIC_COMMAND_DONE(true);
    if (token.type == SHELL_TOKEN_HEREDOC &&
        token.position >= heredoc_sequence_after) {
      switch (semantic_command_collect_heredocs(
          command, shell_tokenizer_contextual_prefix(&state))) {
      case SEMANTIC_HEREDOC_READY:
        break;
      case SEMANTIC_HEREDOC_DEFERRED:
        SEMANTIC_COMMAND_DONE(false);
      case SEMANTIC_HEREDOC_FAILED:
        SEMANTIC_COMMAND_DONE(true);
      }
      if (command->heredoc_body_count) {
        semantic_heredoc_body_t *body = &command->heredoc_bodies[0];
        return semantic_command_expand(command, current, body->text,
                                       body->length, true, false,
                                       SEMANTIC_COMMAND_HEREDOC_BODY);
      }
    }
  semantic_after_heredoc_sequence:
    if (redirect_operand_end != 0 && token.position < redirect_operand_end)
      continue;
    redirect_operand_end = 0;
    bool after_compound = compound_end;
    compound_end = false;
    if (list_operator) {
      if (semantic_finish_builtin(&builtin, input))
        SEMANTIC_COMMAND_DONE(true);
      if (integer_assignment)
        SEMANTIC_COMMAND_DONE(true);
      command_start = true;
      awaiting_command = false;
      pipeline_prefix = semantic_pipeline_prefix_initial();
      if (token.type == SHELL_TOKEN_PIPE || token.type == SHELL_TOKEN_PIPE_BOTH)
        pipeline_prefix.eligible = false;
      builtin = (semantic_builtin_state_t){0};
      semantic_word_end = 0;
      continue;
    }
    if (after_compound && control_token_is_word(&token)) {
      const shell_keyword_t *keyword =
          shell_source_keyword(input, input_length, token.position, NULL);
      if (keyword && (keyword->kind == SHELL_KEYWORD_THEN ||
                      keyword->kind == SHELL_KEYWORD_ELIF ||
                      keyword->kind == SHELL_KEYWORD_ELSE)) {
        command_start = true;
        awaiting_command = false;
        pipeline_prefix = semantic_pipeline_prefix_initial();
        builtin = (semantic_builtin_state_t){0};
        semantic_word_end = 0;
        continue;
      }
      if (keyword && keyword->kind == SHELL_KEYWORD_FI) {
        compound_end = true;
        builtin = (semantic_builtin_state_t){0};
        semantic_word_end = 0;
        continue;
      }
    }
    if (reserved_word_position &&
        token_starts_bash_compound_command(&token, input, input_length))
      SEMANTIC_COMMAND_DONE(true);
    if (token.type == SHELL_TOKEN_GROUP_START ||
        token.type == SHELL_TOKEN_SUBSHELL_START) {
      if (integer_assignment)
        SEMANTIC_COMMAND_DONE(true);
      /* Defer an over-capacity source to the parser's resource-limit boundary.
       * This classifier does not turn exhaustion into unsupported syntax. */
      if (compound_depth == SHELL_MAX_GROUPS)
        SEMANTIC_COMMAND_DONE(false);
      compound_prefixes[compound_depth++] = pipeline_prefix;
      command_start = true;
      awaiting_command = false;
      pipeline_prefix = semantic_pipeline_prefix_initial();
      builtin = (semantic_builtin_state_t){0};
      semantic_word_end = 0;
      continue;
    }
    if (token.type == SHELL_TOKEN_GROUP_END ||
        token.type == SHELL_TOKEN_SUBSHELL_END) {
      if (semantic_finish_builtin(&builtin, input))
        SEMANTIC_COMMAND_DONE(true);
      if (integer_assignment)
        SEMANTIC_COMMAND_DONE(true);
      command_start = false;
      compound_end = true;
      awaiting_command = false;
      pipeline_prefix = compound_depth != 0
                            ? compound_prefixes[--compound_depth]
                            : (semantic_pipeline_prefix_t){0};
      builtin = (semantic_builtin_state_t){0};
      semantic_word_end = 0;
      continue;
    }
    if (shell_token_type_is_redirection(token.type)) {
      /* Resettable predefined names require graph-side path state. Names whose
       * prohibited capability can never be removed remain source-semantically
       * unsupported and need no deferred graph verdict. */
      size_t name_after;
      if (shell_source_parse_named_fd_at_word_start(
              token.start, 0, token.length, &name_after)) {
        unsigned properties =
            shell_builtin_name_properties(token.start + 1, name_after - 2);
        if ((properties & (SHELL_VARIABLE_UNSTABLE | SHELL_VARIABLE_READONLY |
                           SHELL_VARIABLE_ARRAY | SHELL_VARIABLE_FROZEN)) &&
            !(properties & SHELL_VARIABLE_DESPECIALIZES_ON_UNSET))
          SEMANTIC_COMMAND_DONE(true);
      }
      redirect_operand_end = full_redirect_end(input, input_length, &token);
      continue;
    }

    if (semantic_word_end != 0 && token.position < semantic_word_end)
      continue;
    semantic_word_end = 0;
    if (word_token)
      semantic_word_end = expansion_word_end;

    /* A lexer can recognize the spelling NAME[index]=value without knowing
     * whether it occupies an assignment-prefix position.  Outside that
     * position Bash passes it as an ordinary argument (for example,
     * `echo a[0]=b`), so reject it only when it has array-assignment
     * semantics.  Declaration builtins also give their operands that meaning.
     */
    if (token.type == SHELL_TOKEN_ARRAY_ASSIGNMENT &&
        (command_start ||
         shell_source_array_assignment_is_compound(token.start, token.length)))
      SEMANTIC_COMMAND_DONE(true);

    if (word_token &&
        shell_source_word_is_elided(input + token.position,
                                    semantic_word_end - token.position)) {
      /* Expansion can remove a command word, but cannot reopen the lexical
       * assignment/reserved-word prefix. Keep looking only for argv[0]. */
      awaiting_command |= command_start;
      command_start = false;
      continue;
    }
    if (command_start || awaiting_command) {
      if (command_start && token.type == SHELL_TOKEN_PIPE_NEGATE)
        continue;
      /* Loop, `case`, `select`, `coproc` and function syntax is unsupported
       * whether complete or incomplete. The list validator retains its
       * diagnostic control grammar separately; this forward semantic pass only
       * needs the command-position keyword or function introducer, not another
       * descendant walk. */
      if (reserved_word_position) {
        const shell_keyword_t *keyword =
            shell_source_keyword(input, input_length, token.position, NULL);
        /* The `if` family is supported: its introducers leave command
         * position open as a brace does, and `fi` ends the compound as its
         * closer does. The fast parser places each keyword in an `if` or
         * rejects it. Every other reserved word, and a function definition,
         * stays unsupported. */
        if (keyword && (keyword->kind == SHELL_KEYWORD_IF ||
                        keyword->kind == SHELL_KEYWORD_THEN ||
                        keyword->kind == SHELL_KEYWORD_ELIF ||
                        keyword->kind == SHELL_KEYWORD_ELSE)) {
          command_start = true;
          awaiting_command = false;
          pipeline_prefix = semantic_pipeline_prefix_initial();
          builtin = (semantic_builtin_state_t){0};
          semantic_word_end = 0;
          continue;
        }
        if (keyword && keyword->kind == SHELL_KEYWORD_FI) {
          command_start = false;
          compound_end = true;
          awaiting_command = false;
          builtin = (semantic_builtin_state_t){0};
          semantic_word_end = 0;
          continue;
        }
        if (keyword || control_token_starts_function_definition(&token, input,
                                                                input_length)) {
          if (keyword && keyword->kind == SHELL_KEYWORD_CASE)
            semantic_needs_grammar = true;
          SEMANTIC_COMMAND_DONE(true);
        }
      }
      /* Scalar assignment prefixes do not consume the command-word position.
       * Keep looking so `VAR=x declare -a values` cannot evade the semantic
       * rejection. */
      shell_source_assignment_word_t assignment;
      if (command_start && control_token_is_word(&token) &&
          shell_source_parse_scalar_assignment_word(token.start, token.length,
                                                    &assignment)) {
        /* POSIXLY_CORRECT changes Bash's current-shell assignment lifetime.
         * A leading assignment is normally temporary, but rejecting this
         * spelling keeps the supported-source contract independent of which
         * command follows it. The executor separately makes the variable
         * readonly before source evaluation to contain dynamic writers. */
        unsigned properties =
            shell_builtin_name_properties(token.start, assignment.name_end);
        if (properties & SHELL_VARIABLE_FROZEN)
          SEMANTIC_COMMAND_DONE(true);
        if ((properties & SHELL_VARIABLE_INTEGER) &&
            !(properties & SHELL_VARIABLE_DESPECIALIZES_ON_UNSET)) {
          if (assignment.append)
            SEMANTIC_COMMAND_DONE(true);
          integer_assignment = true;
        }
        continue;
      }
      integer_assignment = false;
      size_t word_length = semantic_word_end > token.position
                               ? semantic_word_end - token.position
                               : 0;
      shell_source_wrapper_step_t wrapper_step = shell_source_wrapper_start(
          &builtin.wrapper, input + token.position, word_length);
      if (wrapper_step == SHELL_SOURCE_WRAPPER_STATIC_TARGET) {
        if (semantic_set_builtin_target(input, input_length, &token, &builtin))
          SEMANTIC_COMMAND_DONE(true);
      } else if (wrapper_step != SHELL_SOURCE_WRAPPER_MORE) {
        builtin = (semantic_builtin_state_t){0};
      }
      command_start = false;
      awaiting_command = false;
      continue;
    }
    if (builtin.wrapper.kind != SHELL_SOURCE_WRAPPER_NONE) {
      size_t word_length = semantic_word_end > token.position
                               ? semantic_word_end - token.position
                               : 0;
      shell_source_wrapper_step_t wrapper_step = shell_source_wrapper_consume(
          &builtin.wrapper, input + token.position, word_length);
      if (wrapper_step == SHELL_SOURCE_WRAPPER_STATIC_TARGET) {
        if (semantic_set_builtin_target(input, input_length, &token, &builtin))
          SEMANTIC_COMMAND_DONE(true);
      } else if (wrapper_step != SHELL_SOURCE_WRAPPER_MORE) {
        builtin = (semantic_builtin_state_t){0};
      }
      continue;
    }
    if (builtin.registry_report) {
      if (semantic_word_end <= token.position)
        SEMANTIC_COMMAND_DONE(false);
      if (!shell_builtin_registry_query_word(
              &builtin.registry, input + token.position,
              semantic_word_end - token.position))
        SEMANTIC_COMMAND_DONE(true);
      continue;
    }
    if (builtin.test_builtin) {
      /* The syntax boundary owns incomplete words. Retain compact role facts
       * until the command boundary supplies Bash's expression arity. */
      if (semantic_word_end <= token.position)
        SEMANTIC_COMMAND_DONE(false);
      if (semantic_test_observer || semantic_variable_observer) {
        if (builtin.test_word_count == SHELL_DEP_MAX_TOKENS)
          builtin.test_word_overflow = true;
        else
          builtin.test_words[builtin.test_word_count++] = (shell_source_span_t){
              (uint32_t)token.position,
              (uint32_t)(semantic_word_end - token.position)};
      }
      shell_builtin_test_word(&builtin.test, input + token.position,
                              semantic_word_end - token.position);
      continue;
    }
    if (builtin.set_builtin) {
      if (semantic_word_has_dynamic_syntax(input, input_length, &token,
                                           semantic_word_end))
        /* A runtime word can become either a short option or the operand of
         * a pending -o/+o selector. Option state is deliberately fixed for a
         * supported source, so this ambiguity is rejected at this boundary. */
        SEMANTIC_COMMAND_DONE(true);
      shell_set_word_t option = SHELL_SET_WORD_INIT;
      (void)token_visit_static_word(input, input_length, &token,
                                    shell_set_word_byte, &option);
      shell_set_scan_outcome_t outcome =
          shell_set_request_word(&builtin.set_request, &option);
      if (outcome == SHELL_SET_SCAN_MUTATES)
        SEMANTIC_COMMAND_DONE(true);
      builtin.set_builtin = outcome == SHELL_SET_SCAN_OPTIONS;
      continue;
    }
    if (builtin.getopts_builtin) {
      if (shell_builtin_getopts_word(&builtin.getopts, input + token.position,
                                     semantic_word_end - token.position) &
          SHELL_BUILTIN_ROLE_UNSUPPORTED)
        SEMANTIC_COMMAND_DONE(true);
      continue;
    }
    if (builtin.read_builtin) {
      unsigned roles =
          shell_builtin_read_word(&builtin.read, input + token.position,
                                  semantic_word_end - token.position);
      if ((roles & SHELL_BUILTIN_ROLE_UNSUPPORTED) ||
          ((roles & SHELL_BUILTIN_ROLE_READ_CONTEXT) &&
           !semantic_read_fd_observer) ||
          ((roles & SHELL_BUILTIN_ROLE_TARGET) &&
           word_has_array_designator_after(
               input + token.position, semantic_word_end - token.position, 0)))
        SEMANTIC_COMMAND_DONE(true);
      if (semantic_read_fd_observer &&
          (builtin.read.fd_kind || builtin.read.parameter))
        semantic_read_fd_observer(
            input + token.position, builtin.read.fd_number,
            builtin.read.fd_kind, builtin.read.parameter,
            builtin.read.parameter_length, builtin.read.parameter_identity,
            semantic_token_context);
      continue;
    }
    if (builtin.unset_builtin) {
      unsigned roles =
          shell_builtin_unset_word(&builtin.unset, input + token.position,
                                   semantic_word_end - token.position);
      if ((roles & SHELL_BUILTIN_ROLE_TARGET) &&
          word_has_array_designator_after(
              input + token.position, semantic_word_end - token.position, 0))
        SEMANTIC_COMMAND_DONE(true);
      continue;
    }
    if (builtin.wait_builtin) {
      /* Redirections do not use up an argv position. Only a following
       * argument can complete this otherwise non-writing usage error. */
      if (builtin.wait_result_pending) {
        shell_wait_result_state_t previous = builtin.wait_result_state;
        if (previous == SHELL_WAIT_RESULT_BOUNDARY &&
            semantic_wait_operand_observer) {
          const char *name;
          size_t length;
          const char *word = input + token.position;
          size_t width = semantic_word_end - token.position;
          if (shell_word_quoted_named_parameter(word, width, &name, &length) &&
              shell_wait_result_plain_name(name, length) &&
              semantic_wait_operand_observer(word, width,
                                             semantic_token_context))
            previous = SHELL_WAIT_RESULT_FIRST_SELECTOR;
        }
        builtin.wait_result_state = shell_wait_result_word(
            previous, builtin.wait_flags, input + token.position,
            semantic_word_end - token.position);
        if (builtin.wait_result_state == SHELL_WAIT_RESULT_UNCOVERED)
          SEMANTIC_COMMAND_DONE(true);
        if (previous == SHELL_WAIT_RESULT_INVALID)
          builtin.wait_builtin = builtin.wait_result_pending = false;
        continue;
      }
      if (builtin.wait_options) {
        if (semantic_word_has_dynamic_syntax(input, input_length, &token,
                                             semantic_word_end)) {
          /* A whole quoted $! is a decimal PID or one empty field.
           * Unlike an arbitrary scalar, it cannot become a -p option. */
          if (!shell_word_special_reference(input + token.position,
                                            semantic_word_end - token.position,
                                            "!", true)) {
            const char *name;
            size_t length;
            if (!semantic_wait_operand_observer ||
                !shell_word_quoted_named_parameter(
                    input + token.position, semantic_word_end - token.position,
                    &name, &length) ||
                !shell_wait_result_plain_name(name, length) ||
                !semantic_wait_operand_observer(
                    input + token.position, semantic_word_end - token.position,
                    semantic_token_context))
              SEMANTIC_COMMAND_DONE(true);
          }
          builtin.wait_options = false;
          builtin.wait_builtin = false;
          continue;
        }
        shell_wait_word_t option = shell_wait_option_word(
            input + token.position, semantic_word_end - token.position);
        builtin.wait_flags |= option.flags;
        if (option.kind == SHELL_WAIT_WORD_RESULT_NEXT) {
          builtin.wait_result_pending = true;
          continue;
        }
        if (option.kind == SHELL_WAIT_WORD_RESULT_ATTACHED ||
            option.kind == SHELL_WAIT_WORD_DYNAMIC)
          SEMANTIC_COMMAND_DONE(true);
        if (option.kind == SHELL_WAIT_WORD_FLAGS)
          continue;
        builtin.wait_options = false;
      }
      builtin.wait_builtin = false;
      continue;
    }
    if (builtin.printf_builtin) {
      /* An incomplete word belongs to the syntax-validation boundary, not
       * the supported-semantics classifier. */
      if (semantic_word_end <= token.position)
        SEMANTIC_COMMAND_DONE(false);
      /* An unresolved attached target is rejected at the source boundary.
       * Fully dynamic option selection retains its unknown-writer role. */
      if (builtin.printf_state.phase == SHELL_PRINTF_OPTIONS &&
          token_has_word_prefix(input, input_length, &token, "-v") &&
          semantic_word_has_dynamic_syntax(input, input_length, &token,
                                           semantic_word_end))
        SEMANTIC_COMMAND_DONE(true);
      size_t length = semantic_word_end - token.position;
      bool separate_target = builtin.printf_state.phase == SHELL_PRINTF_TARGET;
      unsigned roles = shell_builtin_printf_word(
          &builtin.printf_state, input + token.position, length);
      bool certified_target =
          separate_target && (roles & SHELL_BUILTIN_ROLE_TARGET) &&
          (roles & SHELL_BUILTIN_ROLE_DYNAMIC) &&
          semantic_printf_target_observer &&
          semantic_printf_target_observer(input + token.position, length,
                                          semantic_printf_target_context);
      if ((roles & SHELL_BUILTIN_ROLE_UNSUPPORTED) ||
          ((roles & SHELL_BUILTIN_ROLE_TARGET) &&
           (((roles & SHELL_BUILTIN_ROLE_DYNAMIC) && !certified_target) ||
            word_has_array_designator_after(
                input + token.position, length,
                roles & SHELL_BUILTIN_ROLE_ATTACHED ? 2 : 0))))
        SEMANTIC_COMMAND_DONE(true);
      continue;
    }
    if (builtin.shopt) {
      shell_shopt_word_t word = {0};
      if (semantic_word_end <= token.position ||
          !shell_source_visit_static_argument(
              input + token.position, semantic_word_end - token.position,
              shell_shopt_word_byte, &word))
        SEMANTIC_COMMAND_DONE(true);
      switch (shell_shopt_word_kind(&word, !builtin.shopt_options_closed)) {
      case SHELL_SHOPT_END_OPTIONS:
        builtin.shopt_options_closed = true;
        break;
      case SHELL_SHOPT_FLAGS:
        builtin.shopt_flags |= word.flags;
        break;
      case SHELL_SHOPT_USAGE:
        builtin.shopt_usage = true;
        builtin.shopt_options_closed = true;
        break;
      case SHELL_SHOPT_OPERAND: {
        builtin.shopt_options_closed = true;
        unsigned mutation = builtin.shopt_flags & SHELL_SHOPT_MUTATE;
        /* Conflicting flags prevent all setting. A name absent from the
         * pinned namespace is diagnosed; it cannot change the shell state.
         * Bash can still apply the other names in the same request. */
        if (!builtin.shopt_usage && mutation &&
            mutation != SHELL_SHOPT_MUTATE) {
          shell_shopt_operand_fact_t fact =
              shell_shopt_operand_fact(&word, builtin.shopt_flags);
          if (fact.option_state != SHELL_BASH_OPTION_INVALID &&
              !shell_shopt_setting_admitted(fact, builtin.shopt_flags,
                                            semantic_option_domain))
            return SEMANTIC_TASK_UNMODELED;
        }
        break;
      }
      }
      continue;
    }
    if (builtin.declaration) {
      if (semantic_word_end <= token.position)
        SEMANTIC_COMMAND_DONE(false);
      size_t length = semantic_word_end - token.position;
      unsigned roles = shell_builtin_declaration_word(
          &builtin.declaration_state, input + token.position, length);
      if (roles & SHELL_BUILTIN_ROLE_ATTRIBUTE)
        return SEMANTIC_TASK_UNMODELED;
      if ((roles & SHELL_BUILTIN_ROLE_UNSUPPORTED) ||
          ((roles & SHELL_BUILTIN_ROLE_TARGET) &&
           word_has_array_designator_after(input + token.position, length, 0)))
        SEMANTIC_COMMAND_DONE(true);
    }
  }
  command->task.unsupported =
      case_count || semantic_finish_builtin(&builtin, input) ||
      integer_assignment || terminal_empty_time ||
      (parenthesized_substitution && command_start &&
       pipeline_prefix.has_time && !pipeline_prefix.has_stage);
#undef input
#undef input_length
#undef parenthesized_substitution
#undef state
#undef builtin
#undef command_start
#undef compound_end
#undef awaiting_command
#undef integer_assignment
#undef pipeline_prefix
#undef redirect_operand_end
#undef semantic_word_end
#undef expansion_word_end
#undef heredoc_sequence_after
#undef terminal_empty_time
#undef compound_prefixes
#undef compound_depth
#undef case_depth
#undef case_count
#undef case_group_cursor
#undef case_pending
#undef token
#undef case_body
#undef list_operator
#undef reserved_word_position
#undef word_token
#undef SEMANTIC_COMMAND_DONE
  return SEMANTIC_TASK_DONE;
}

/* Keep the resource facts alongside the semantic finding, before ending the
 * operation. A stopped scan is not evidence that the whole source is modeled;
 * an incomplete arithmetic or conditional proof can also look unsupported. */
typedef struct {
  shell_semantic_result_t finding;
  bool allocation_failed, scratch_exhausted, bounded;
} semantic_scan_result_t;

static semantic_scan_result_t
semantic_scan_source(const char *input, size_t input_length,
                     const shell_parse_result_t *parsed) {
  const char *previous_case_source = semantic_case_source;
  const shell_parse_result_t *previous_case_parse = semantic_case_parse;
  semantic_case_source = input;
  semantic_case_parse = parsed;
  shell_source_operation_begin(input ? input : "", input_length);
  shell_semantic_result_t finding =
      semantic_classify(input, input_length, false);
  semantic_scan_result_t result = {
      .finding = finding,
      .allocation_failed = shell_source_allocation_failed(),
      .scratch_exhausted = shell_source_scratch_exhausted(),
      .bounded =
          shell_source_work_exhausted() || shell_source_structural_exhausted(),
  };
  shell_source_operation_end();
  semantic_case_source = previous_case_source;
  semantic_case_parse = previous_case_parse;
  return result;
}

shell_semantic_preflight_t
shell_tokenizer_semantic_preflight(const char *input, size_t input_length) {
  bool previous_needs_grammar = semantic_needs_grammar;
  semantic_needs_grammar = false;
  semantic_scan_result_t result =
      semantic_scan_source(input, input_length, NULL);
  bool needs_grammar = semantic_needs_grammar;
  semantic_needs_grammar = previous_needs_grammar;
  if (result.allocation_failed || result.scratch_exhausted || result.bounded)
    return SHELL_SEMANTIC_PREFLIGHT_NEEDS_GRAMMAR;
  if (result.finding == SHELL_SEMANTIC_OK)
    return SHELL_SEMANTIC_PREFLIGHT_NO_FINDING;
  return needs_grammar ? SHELL_SEMANTIC_PREFLIGHT_NEEDS_GRAMMAR
                       : SHELL_SEMANTIC_PREFLIGHT_UNSUPPORTED;
}

bool shell_tokenizer_has_unsupported_semantics(const char *input,
                                               size_t input_length) {
  semantic_scan_result_t result =
      semantic_scan_source(input, input_length, NULL);
  return result.finding != SHELL_SEMANTIC_OK || result.allocation_failed;
}

shell_semantic_result_t
shell_tokenizer_parsed_semantics(const char *input, size_t input_length,
                                 const shell_parse_result_t *parsed) {
  semantic_scan_result_t result =
      semantic_scan_source(input, input_length, parsed);
  return result.allocation_failed ? SHELL_SEMANTIC_EWORKSPACE : result.finding;
}

static shell_semantic_result_t semantic_inspect_with_wait_observer(
    const char *input, size_t input_length,
    shell_semantic_token_observer_t observer,
    shell_semantic_read_fd_observer_t read_fd,
    shell_semantic_process_observer_t process,
    shell_semantic_variable_observer_t variable,
    shell_semantic_test_observer_t test, void *context,
    const shell_parse_result_t *case_parse,
    shell_bash_option_domain_t option_domain,
    shell_semantic_wait_operand_observer_t wait_operand) {
  shell_semantic_wait_operand_observer_t previous_wait =
      semantic_wait_operand_observer;
  semantic_wait_operand_observer = wait_operand;
  shell_semantic_token_observer_t previous = semantic_token_observer;
  shell_semantic_read_fd_observer_t previous_read = semantic_read_fd_observer;
  shell_semantic_process_observer_t previous_process =
      semantic_process_observer;
  shell_semantic_variable_observer_t previous_variable =
      semantic_variable_observer;
  shell_semantic_test_observer_t previous_test = semantic_test_observer;
  shell_bash_option_domain_t previous_domain = semantic_option_domain;
  bool previous_truncated = semantic_inventory_truncated;
  void *previous_context = semantic_token_context;
  semantic_token_observer = observer;
  semantic_read_fd_observer = read_fd;
  semantic_process_observer = process;
  semantic_variable_observer = variable;
  semantic_test_observer = test;
  semantic_option_domain = option_domain;
  semantic_inventory_truncated = false;
  semantic_token_context = context;
  semantic_scan_result_t scan =
      semantic_scan_source(input, input_length, case_parse);
  shell_semantic_result_t result = SHELL_SEMANTIC_OK;
  if (scan.allocation_failed)
    result = SHELL_SEMANTIC_EWORKSPACE;
  else if (scan.bounded)
    result = SHELL_SEMANTIC_TRUNCATED;
  else if (scan.finding != SHELL_SEMANTIC_OK)
    result = scan.finding;
  else if (scan.scratch_exhausted)
    result = SHELL_SEMANTIC_EWORKSPACE;
  else if (semantic_inventory_truncated)
    result = SHELL_SEMANTIC_TRUNCATED;
  semantic_token_observer = previous;
  semantic_read_fd_observer = previous_read;
  semantic_process_observer = previous_process;
  semantic_variable_observer = previous_variable;
  semantic_test_observer = previous_test;
  semantic_option_domain = previous_domain;
  semantic_inventory_truncated = previous_truncated;
  semantic_token_context = previous_context;
  semantic_wait_operand_observer = previous_wait;
  return result;
}

shell_semantic_result_t
shell_tokenizer_inspect_semantics(const char *input, size_t input_length,
                                  shell_semantic_token_observer_t observer,
                                  shell_semantic_read_fd_observer_t read_fd,
                                  shell_semantic_process_observer_t process,
                                  shell_semantic_variable_observer_t variable,
                                  shell_semantic_test_observer_t test,
                                  void *context,
                                  const shell_parse_result_t *case_parse,
                                  shell_bash_option_domain_t option_domain) {
  return semantic_inspect_with_wait_observer(
      input, input_length, observer, read_fd, process, variable, test, context,
      case_parse, option_domain, NULL);
}

shell_semantic_result_t shell_tokenizer_inspect_semantics_with_wait_observer(
    const char *input, size_t input_length,
    shell_semantic_token_observer_t observer,
    shell_semantic_read_fd_observer_t read_fd,
    shell_semantic_process_observer_t process,
    shell_semantic_variable_observer_t variable,
    shell_semantic_test_observer_t test, void *context,
    const shell_parse_result_t *case_parse,
    shell_bash_option_domain_t option_domain,
    shell_semantic_wait_operand_observer_t wait_operand) {
  return semantic_inspect_with_wait_observer(
      input, input_length, observer, read_fd, process, variable, test, context,
      case_parse, option_domain, wait_operand);
}

shell_semantic_result_t shell_tokenizer_inspect_semantics_with_source_proofs(
    const char *input, size_t input_length,
    shell_semantic_token_observer_t observer,
    shell_semantic_read_fd_observer_t read_fd,
    shell_semantic_process_observer_t process,
    shell_semantic_variable_observer_t variable,
    shell_semantic_test_observer_t test, void *context,
    const shell_parse_result_t *case_parse,
    shell_bash_option_domain_t option_domain,
    shell_semantic_wait_operand_observer_t wait_operand,
    shell_semantic_printf_target_observer_t printf_target,
    shell_semantic_arithmetic_observer_t arithmetic,
    shell_semantic_array_word_observer_t array_word, void *proof_context) {
  shell_semantic_printf_target_observer_t previous =
      semantic_printf_target_observer;
  shell_semantic_arithmetic_observer_t previous_arithmetic =
      semantic_arithmetic_observer;
  semantic_arithmetic_observer = arithmetic;
  shell_semantic_array_word_observer_t saved_array = semantic_array_word;
  semantic_array_word = array_word;
  void *previous_context = semantic_printf_target_context;
  semantic_printf_target_observer = printf_target;
  semantic_printf_target_context = proof_context;
  shell_semantic_result_t result = semantic_inspect_with_wait_observer(
      input, input_length, observer, read_fd, process, variable, test, context,
      case_parse, option_domain, wait_operand);
  semantic_printf_target_observer = previous;
  semantic_arithmetic_observer = previous_arithmetic;
  semantic_array_word = saved_array;
  semantic_printf_target_context = previous_context;
  return result;
}
