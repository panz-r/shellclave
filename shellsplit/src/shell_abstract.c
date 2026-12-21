#define _XOPEN_SOURCE 700
#include "shell_abstract.h"
#include "alloc.h"
#include "shell_ascii.h"
#include "shell_conditional_internal.h"
#include "shell_depgraph_internal.h"
#include "shell_netstring.h"
#include "shell_processor.h"
#include "shell_processor_internal.h"
#include "shell_sequence.h"
#include "shell_sort_internal.h"
#include "shell_source_admission_internal.h"
#include "shell_source_internal.h"
#include "shell_token_regions_internal.h"
#include "shell_token_traits_internal.h"
#include "shell_tokenizer_full.h"
#include "shell_tokenizer_full_internal.h"
#include "shell_word_internal.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* --- Internal Helpers --- */

/* Resource-limited lexical analysis is not a completed classification or
 * sizing pass. Preserve explicit allocation errors from the allocating pass. */
static shell_abstract_status_t abstract_resource_status(void) {
  shell_error_t resource = shell_source_resource_error();
  return resource == SHELL_OK       ? SHELL_ABSTRACT_OK
         : resource == SHELL_ENOMEM ? SHELL_ABSTRACT_ENOMEM
                                    : SHELL_ABSTRACT_EOVERFLOW;
}

static shell_abstract_status_t
abstract_resource_result(shell_abstract_status_t status) {
  shell_abstract_status_t resource = abstract_resource_status();
  return status == SHELL_ABSTRACT_ENOMEM || resource == SHELL_ABSTRACT_OK
             ? status
             : resource;
}

static const char *SHELL_ABSTRACT_TYPE_NAMES[] = {
    "EV", "PV", "SV", "AP", "RP", "HP", "GB", "CS", "AR", "STR", "RD", "CT"};

static const char *SHELL_PATH_CATEGORY_NAMES[] = {
    "ROOT",    "ETC",  "VAR", "USR",   "HOME",     "TMP",
    "PROC",    "SYS",  "DEV", "OPT",   "SRV",      "RUN",
    "SYSROOT", "BOOT", "MNT", "MEDIA", "SNAPSHOT", "OTHER"};

/* --- Token Classification Helpers --- */

/* The abstract representation deliberately keeps parameter operators in the
 * source spelling, but variable metadata must name the parameter selected by
 * that spelling rather than treating the operator and its word as part of the
 * name. A prefix-name expansion is different: it has no one static parameter
 * name, so callers receive a NULL name and inspect `original` if needed. */
typedef struct {
  shell_abstract_type_t type;
  size_t name_start;
  size_t name_length;
  bool is_braced;
  bool has_static_name;
} shell_abstract_variable_info_t;

static bool abstract_special_parameter(char c) {
  return shell_ascii_in("?#$-!@*", c);
}

/* These metadata recognizers reject non-variable or malformed spellings.
 * text is a valid byte span and output storage is required; successful name
 * offsets refer to that span. Storage validity is not checked here. */
static SHELL_NONNULL(1, 4, 5) bool abstract_parse_parameter_name(
    const char *text, size_t length, size_t position,
    shell_abstract_variable_info_t *out, size_t *after) {
  if (position >= length)
    return false;

  position = shell_source_skip_escaped_line_endings(text, length, position);
  if (position >= length)
    return false;
  unsigned char first = (unsigned char)text[position];
  out->name_start = position;
  if (shell_ascii_digit(first)) {
    do {
      position++;
      position = shell_source_skip_escaped_line_endings(text, length, position);
    } while (position < length &&
             shell_ascii_digit((unsigned char)text[position]));
    out->type = SHELL_ABSTRACT_PV;
  } else if (shell_ascii_alpha(first) || first == '_') {
    do {
      position++;
      position = shell_source_skip_escaped_line_endings(text, length, position);
    } while (position < length &&
             (shell_ascii_alnum((unsigned char)text[position]) ||
              text[position] == '_'));
    out->type = SHELL_ABSTRACT_EV;
  } else if (abstract_special_parameter((char)first)) {
    position++;
    out->type = SHELL_ABSTRACT_SV;
  } else {
    return false;
  }
  out->name_length = position - out->name_start;
  out->has_static_name = true;
  *after = position;
  return true;
}

static SHELL_NONNULL(1, 3) bool abstract_parse_variable(
    const char *text, size_t length, shell_abstract_variable_info_t *out) {
  if (length < 2 || text[0] != '$')
    return false;
  memset(out, 0, sizeof(*out));

  size_t brace = shell_source_logical_following(text, length, 0);
  if (brace >= length)
    return false;
  if (text[brace] != '{') {
    size_t after = 0;
    return abstract_parse_parameter_name(text, length, brace, out, &after) &&
           after == length;
  }

  if (length < 4 || text[length - 1] != '}')
    return false;
  out->is_braced = true;
  const size_t body_end = length - 1;
  size_t position = shell_source_logical_following(text, length, brace);
  if (position >= body_end)
    return false;

  /* Include the closing brace so the shared scanner can distinguish a
   * direct special parameter from a length or indirection operator. */
  bool indirect, length_operator;
  size_t after;
  if (shell_source_skip_parameter_head(text, length, position, &after,
                                       &indirect, &length_operator) !=
      SHELL_SOURCE_PARAMETER_COMPLETE)
    return false;
  if (indirect || length_operator)
    position = shell_source_logical_following(text, body_end, position);
  if (!abstract_parse_parameter_name(text, body_end, position, out, &after))
    return false;

  /* A final '*' or '@' after an indirect name enumerates a dynamic set. */
  if (indirect && out->type == SHELL_ABSTRACT_EV && after < body_end &&
      (text[after] == '*' || text[after] == '@') &&
      shell_source_logical_following(text, body_end, after) == body_end) {
    out->has_static_name = false;
    out->name_length = 0;
  }
  return true;
}

/* Full-token variable tokens can retain double-quoted literal surroundings.
 * Keep their established whole-token abstraction while extracting metadata
 * from the expansion itself. Compound unquoted words reach this helper with
 * the variable span already isolated. The expansion occupies
 * text[*variable_start, *variable_after). */
static SHELL_NONNULL(1, 3, 4, 5) bool abstract_variable_info_span(
    const char *text, size_t length, shell_abstract_variable_info_t *out,
    size_t *variable_start, size_t *variable_after) {
  *variable_start = 0;
  *variable_after = length;
  if (abstract_parse_variable(text, length, out))
    return true;
  if (length >= 2 && text[0] == '"' && text[length - 1] == '"' &&
      abstract_parse_variable(text + 1, length - 2, out)) {
    *variable_start = 1;
    *variable_after = length - 1;
    return true;
  }

  shell_source_variable_scan_t scan = {0};
  size_t start = 0;
  size_t after = 0;
  if (!shell_source_next_variable_expansion(text, length, &scan, &start,
                                            &after) ||
      !abstract_parse_variable(text + start, after - start, out))
    return false;
  *variable_start = start;
  *variable_after = after;
  return true;
}

static SHELL_NONNULL(1, 3, 4) bool abstract_variable_info_from_token(
    const char *text, size_t length, shell_abstract_variable_info_t *out,
    size_t *variable_start) {
  size_t variable_after;
  return abstract_variable_info_span(text, length, out, variable_start,
                                     &variable_after);
}

/* A plain reference is `$name` or `${name}`: the expansion selects the named
 * parameter's value and applies no operator. Length (`${#name}`), indirection
 * (`${!name}`), subscripts, defaults, alternates, substrings and pattern edits
 * all change the result, so a plain environment lookup cannot represent them.
 */
static SHELL_NONNULL(1) bool abstract_variable_is_plain(const char *text,
                                                        size_t length) {
  shell_abstract_variable_info_t info = {0};
  size_t start, after;
  if (!abstract_variable_info_span(text, length, &info, &start, &after))
    return false;
  if (!info.is_braced)
    return true;
  const char *expansion = text + start;
  size_t expansion_length = after - start;
  size_t brace = shell_source_logical_following(expansion, expansion_length, 0);
  size_t first =
      shell_source_logical_following(expansion, expansion_length, brace);
  size_t name_end = info.name_start + info.name_length;
  return first == info.name_start &&
         shell_source_skip_escaped_line_endings(
             expansion, expansion_length - 1, name_end) == expansion_length - 1;
}

static SHELL_NONNULL(1, 3) bool abstract_variable_info(
    const char *text, size_t length, shell_abstract_variable_info_t *out) {
  size_t variable_start = 0;
  return abstract_variable_info_from_token(text, length, out, &variable_start);
}

/* NULL has_static_name omits the optional static-name discriminator. */
static SHELL_NONNULL(1) char *abstract_variable_name_copy(
    const char *text, size_t length, bool *has_static_name) {
  if (has_static_name)
    *has_static_name = false;
  shell_abstract_variable_info_t info = {0};
  size_t variable_start = 0;
  if (!abstract_variable_info_from_token(text, length, &info, &variable_start))
    return NULL;
  if (has_static_name)
    *has_static_name = info.has_static_name;
  if (!info.has_static_name)
    return NULL;
  const char *name = text + variable_start + info.name_start;
  size_t raw_length = info.name_length;
  if (shell_source_resource_error() == SHELL_OK &&
      !memchr(name, '\\', raw_length))
    return strndup(name, raw_length);
  size_t logical_length = 0;
  for (size_t position = 0; position < raw_length;) {
    size_t next =
        shell_source_skip_escaped_line_endings(name, raw_length, position);
    if (next != position) {
      position = next;
      continue;
    }
    logical_length++;
    position++;
  }
  if (shell_source_resource_error() != SHELL_OK)
    return NULL;
  if (logical_length == raw_length)
    return strndup(name, raw_length);
  char *copy = malloc(logical_length + 1);
  if (!copy)
    return NULL;
  size_t written = 0;
  for (size_t position = 0; position < raw_length;) {
    if (shell_source_resource_error() != SHELL_OK)
      goto fail;
    const char *slash = memchr(name + position, '\\', raw_length - position);
    size_t run =
        slash ? (size_t)(slash - (name + position)) : raw_length - position;
    if (run) {
      if (run > logical_length - written)
        goto fail;
      memcpy(copy + written, name + position, run);
      written += run;
      position += run;
      continue;
    }
    size_t next =
        shell_source_skip_escaped_line_endings(name, raw_length, position);
    if (shell_source_resource_error() != SHELL_OK)
      goto fail;
    if (next != position) {
      position = next;
      continue;
    }
    if (written == logical_length)
      goto fail;
    copy[written++] = name[position++];
  }
  if (written != logical_length)
    goto fail;
  copy[written] = '\0';
  return copy;
fail:
  free(copy);
  return NULL;
}

/* Pathname classification follows the word's decoded static value, not its
 * source spelling: `\/etc/passwd` and `""/etc/passwd` both name /etc/passwd.
 * Only the leading bytes and the presence of a slash are classified, so the
 * visitor streams a bounded prefix rather than materializing the word. A word
 * that cannot be decoded keeps its source spelling. */
typedef struct {
  size_t length;
  char prefix[3];
  bool has_slash;
} abstract_path_shape_t;

static bool abstract_path_shape_byte(unsigned char byte, size_t position,
                                     void *context) {
  abstract_path_shape_t *shape = context;
  if (position < sizeof(shape->prefix))
    shape->prefix[position] = (char)byte;
  shape->has_slash |= byte == '/';
  shape->length = position + 1;
  return true;
}

/* Visit the value of text read inside double quotes: a backslash escapes only
 * `$`, a backtick, `"` and itself, an escaped line ending vanishes, and every
 * other backslash is literal. text is a literal span between expansions, so
 * it holds no unescaped double quote. Returns the number of bytes visited,
 * which is at most len: each visited byte consumes at least one of text. */
static SHELL_NONNULL(1) size_t
    abstract_visit_double_quoted(const char *text, size_t len,
                                 bool (*visit)(unsigned char, size_t, void *),
                                 void *context) {
  if (shell_source_work_exhausted())
    return 0;
  size_t decoded = 0;
  for (size_t position = 0; position < len;) {
    if (text[position] == '\\') {
      size_t next = shell_source_skip_escaped_line_endings(text, len, position);
      if (next != position) {
        position = next;
        continue;
      }
    }
    if (text[position] == '\\' && position + 1 < len &&
        text[position + 1] != '\0' && strchr("$`\"\\", text[position + 1]))
      position++;
    visit((unsigned char)text[position++], decoded++, context);
  }
  return decoded;
}

static SHELL_NONNULL(1) abstract_path_shape_t
    abstract_path_shape(const char *text, size_t len) {
  abstract_path_shape_t shape = {0};
  size_t decoded = 0;
  if (shell_process_visit_word_value(text, len, abstract_path_shape_byte,
                                     &shape, &decoded) == SHELL_PROCESS_OK)
    return shape;
  abstract_path_shape_t raw = {.length = len};
  size_t prefix = len < sizeof(raw.prefix) ? len : sizeof(raw.prefix);
  if (prefix)
    memcpy(raw.prefix, text, prefix);
  raw.has_slash = memchr(text, '/', len) != NULL;
  return raw;
}

/**
 * Check if the decoded word is an absolute path
 */
static bool is_absolute_path(const abstract_path_shape_t *shape) {
  return shape->length != 0 && shape->prefix[0] == '/';
}

/* A byte that can start a login name: the POSIX portable filename characters.
 * The account database of the analyzing host is not the environment under
 * analysis, so any such name may be an account. */
static bool tilde_login_name_byte(unsigned char byte) {
  return shell_ascii_alnum(byte) || byte == '_' || byte == '.' || byte == '-';
}

/**
 * Whether the word starts with a tilde prefix that Bash expands: unquoted and
 * uncancelled through its delimiter, and naming the home directory (`~`), the
 * working directories (`~+`, `~-`), a directory-stack entry (`~N`, `~+N`,
 * `~-N`) or a possible login name. Quoting is a source property, so the shared
 * source scanner decides it. Whether a login name exists is a fact of the
 * account database, which the context does not supply; a prefix that may name
 * one, such as `~_apt` or `~0a`, is therefore a home path, never a relative
 * path. A prefix whose body cannot start a login name stays literal.
 */
static bool has_expanding_tilde_prefix(const char *source, size_t len) {
  if (len == 0 || source[0] != '~' ||
      !shell_source_conditional_has_tilde_expansion(source, len))
    return false;
  /* The byte after an escaped line ending is the logically adjacent one. */
  size_t second = shell_source_logical_following(source, len, 0);
  if (second == len || source[second] == '/')
    return true;
  size_t name = second;
  bool signed_selector = source[second] == '+' || source[second] == '-';
  if (signed_selector) {
    size_t third = shell_source_logical_following(source, len, second);
    if (third == len || source[third] == '/')
      return true;
    second = third;
  }
  /* `~N`, `~+N` and `~-N` select a directory-stack entry; the digits end at
   * the end of the word or a slash. Digits followed by anything else begin a
   * login name instead. */
  if (shell_ascii_digit((unsigned char)source[second])) {
    size_t end = second;
    while (end < len && shell_ascii_digit((unsigned char)source[end]))
      end = shell_source_logical_following(source, len, end);
    if (end == len || source[end] == '/')
      return true;
  }
  return tilde_login_name_byte((unsigned char)source[name]);
}

/**
 * Check if the decoded word is a relative path. A literal `~` decodes to the
 * same byte as an active tilde prefix, so `source` supplies the quoting.
 */
static bool is_relative_path(const abstract_path_shape_t *shape,
                             const char *source, size_t source_len) {
  if (shape->length == 0)
    return false;
  const char *s = shape->prefix;
  size_t len = shape->length;

  // ./ or ../
  if (len >= 2 && s[0] == '.' && s[1] == '/')
    return true;
  if (len >= 3 && s[0] == '.' && s[1] == '.' && s[2] == '/')
    return true;
  if (len == 2 && s[0] == '.' && s[1] == '.')
    return true;
  if (len == 1 && s[0] == '.')
    return true;

  // Contains / but not absolute and not starting with an expanding tilde.
  return shape->has_slash && !has_expanding_tilde_prefix(source, source_len);
}

/**
 * Check if string is a tilde path (~, ~+, ~- or ~user) that Bash expands
 */
static bool is_home_path(const char *s, size_t len) {
  return has_expanding_tilde_prefix(s, len);
}

/* The path kind of a literal span read inside double quotes. Quoting cancels a
 * tilde prefix and pattern characters, so the span is an absolute or relative
 * path by its decoded value alone, never a home path or a glob. */
static SHELL_NONNULL(1, 3) bool abstract_double_quoted_path_type(
    const char *text, size_t len, shell_abstract_type_t *type) {
  abstract_path_shape_t shape = {0};
  abstract_visit_double_quoted(text, len, abstract_path_shape_byte, &shape);
  if (is_absolute_path(&shape))
    *type = SHELL_ABSTRACT_AP;
  else if (is_relative_path(&shape, NULL, 0))
    *type = SHELL_ABSTRACT_RP;
  else
    return false;
  return true;
}

/* `>&` and `1>&` overload their operand: Bash treats a pathname as a target
 * for stdout and stderr, and a descriptor or `-` as duplication or close. Any
 * other descriptor prefix always selects duplication. The operator may
 * contain escaped line endings, which the logical spelling ignores. */
static bool redirection_is_legacy_output(const shell_token_t *token) {
  return shell_source_redirect_legacy_output(token->start, token->length);
}

static bool redirection_consumes_operand(const shell_token_t *token) {
  shell_lex_redirect_t redirect;
  return token->type != SHELL_TOKEN_HEREDOC &&
         shell_source_redirect_at(token->start, 0, token->length, &redirect) &&
         !redirect.duplicate &&
         shell_source_skip_escaped_line_endings(token->start, token->length,
                                                redirect.operator_end) ==
             token->length;
}

/**
 * Classify a raw token string
 */
static SHELL_NONNULL(1) shell_token_type_t
    classify_raw_token(const char *text, size_t len) {
  size_t leading = shell_source_skip_escaped_line_endings(text, len, 0);
  text += leading;
  len -= leading;
  if (len == 0)
    return SHELL_TOKEN_END;

  /* A direct process substitution is one token, including when its body
   * contains path or pattern syntax. */
  if (shell_source_word_is_process_substitution(text, len))
    return SHELL_TOKEN_PROCESS_SUB;

  /* Match one complete ANSI-C quoted fragment, not just its delimiters. */
  size_t ansi_after;
  if (shell_source_skip_complete_ansi_c_quote(text, len, 0, &ansi_after) &&
      shell_source_skip_escaped_line_endings(text, len, ansi_after) == len)
    return SHELL_TOKEN_ANSI_C_QUOTED;

  /* A word can start/end with quoted fragments and still contain active
   * pattern syntax between them. Classify the whole word, not its endpoints. */
  bool has_glob = shell_source_word_has_glob(text, len);

  // Handle quoted strings
  if (!has_glob && ((text[0] == '"' && text[len - 1] == '"') ||
                    (text[0] == '\'' && text[len - 1] == '\''))) {
    return SHELL_TOKEN_ARGUMENT; // Will be treated as string in abstraction
  }

  /* An opener split by an escaped line ending is the same opener, so the whole
   * word is also read through the logical scanners. */
  size_t substitution_after = 0, open = 0;
  bool logical_arithmetic =
      shell_source_dollar_arithmetic_open(text, len, 0, NULL) &&
      shell_source_skip_arithmetic_expansion(text, len, 0,
                                             &substitution_after) &&
      shell_source_skip_escaped_line_endings(text, len, substitution_after) ==
          len;
  bool logical_substitution =
      !logical_arithmetic &&
      shell_source_dollar_parentheses_open(text, len, 0, &open) &&
      !shell_source_dollar_arithmetic_open(text, len, 0, NULL) &&
      shell_source_find_balanced_parentheses(text, len, open,
                                             &substitution_after) &&
      shell_source_skip_escaped_line_endings(text, len, substitution_after) ==
          len;

  // A raw expansion token must cover the entire word, not just match its
  // first and last delimiters. Adjacent expansions are composite words.
  if (logical_arithmetic)
    return SHELL_TOKEN_ARITHMETIC;

  if (logical_substitution ||
      (text[0] == '`' &&
       shell_source_skip_complete_backtick(text, len, 0, &substitution_after) &&
       shell_source_skip_escaped_line_endings(text, len, substitution_after) ==
           len))
    return SHELL_TOKEN_SUBSHELL;

  // Variables
  if (text[0] == '$' && !has_glob) {
    shell_abstract_variable_info_t variable = {0};
    size_t after;
    if (shell_source_skip_variable_expansion(text, len, 0, &after) &&
        shell_source_skip_escaped_line_endings(text, len, after) == len &&
        abstract_parse_variable(text, after, &variable))
      return variable.type == SHELL_ABSTRACT_EV ? SHELL_TOKEN_VARIABLE
                                                : SHELL_TOKEN_SPECIAL_VAR;
    return SHELL_TOKEN_ARGUMENT;
  }

  // Paths take precedence over the glob classification below
  abstract_path_shape_t shape = abstract_path_shape(text, len);
  if (is_absolute_path(&shape)) {
    return SHELL_TOKEN_ARGUMENT; // Will be classified as path in abstraction
  }
  if (is_home_path(text, len)) {
    return SHELL_TOKEN_ARGUMENT;
  }
  if (is_relative_path(&shape, text, len)) {
    return SHELL_TOKEN_ARGUMENT;
  }

  /* As in the type signature, an option-shaped word can acquire its active
   * pathname pattern from an unquoted parameter value operand. Keep the
   * complete-expansion and pathname classifications above unchanged. */
  if (has_glob ||
      (text[0] == '-' && shell_source_word_has_parameter_value_glob(text, len)))
    return SHELL_TOKEN_GLOB;

  return SHELL_TOKEN_ARGUMENT;
}

shell_token_type_t shell_classify_raw_token(const char *text, size_t len) {
  SHELL_SOURCE_INLINE_STORAGE(inline_storage);

  /* Framing a standalone substitution can need source-sized heredoc scratch.
   * This enum-only diagnostic API has no resource-error result. */
  if (SHELL_SOURCE_OPERATION_BEGIN_OWNED(inline_storage, text, len) != SHELL_OK)
    return SHELL_TOKEN_ARGUMENT;
  shell_token_type_t type = classify_raw_token(text, len);
  if (shell_source_resource_error() != SHELL_OK)
    type = SHELL_TOKEN_ARGUMENT;
  shell_source_operation_end();
  return type;
}

/* --- ABSTRACTION HELPERS --- */

/**
 * Create abstraction string for a type and index
 */
static char *make_abstraction(shell_abstract_type_t type, size_t index) {
  const char *type_str = SHELL_ABSTRACT_TYPE_NAMES[type];
  int needed = snprintf(NULL, 0, "$%s_%zu", type_str, index);
  if (needed < 0)
    return NULL;
  char *result = malloc((size_t)needed + 1);
  if (!result)
    return NULL;
  snprintf(result, (size_t)needed + 1, "$%s_%zu", type_str, index);
  return result;
}

static SHELL_NONNULL(1) bool abstract_type_found(shell_abstract_type_t *out,
                                                 shell_abstract_type_t type) {
  *out = type;
  return true;
}

/**
 * Determine the abstract type from token type and path classification.
 * Returns false, leaving *type untouched, for a word that has no abstraction;
 * the type enum is unsigned-compatible, so absence is not encoded in it.
 */
static SHELL_NONNULL(2, 4) bool try_abstract_type(shell_token_type_t tok_type,
                                                  const char *text, size_t len,
                                                  shell_abstract_type_t *type) {
  // Handle known types from tokenizer directly
  switch (tok_type) {
  case SHELL_TOKEN_VARIABLE:
  case SHELL_TOKEN_VARIABLE_QUOTED:
  case SHELL_TOKEN_SPECIAL_VAR: {
    shell_abstract_variable_info_t variable = {0};
    return abstract_type_found(
        type, abstract_variable_info(text, len, &variable) ? variable.type
                                                           : SHELL_ABSTRACT_EV);
  }

  case SHELL_TOKEN_GLOB:
  case SHELL_TOKEN_EXTGLOB:
    return abstract_type_found(type, SHELL_ABSTRACT_GB);

  case SHELL_TOKEN_ANSI_C_QUOTED:
    return abstract_type_found(type, SHELL_ABSTRACT_STR);

  case SHELL_TOKEN_SUBSHELL:
  case SHELL_TOKEN_PROCESS_SUB:
    return abstract_type_found(type, SHELL_ABSTRACT_CS);

  case SHELL_TOKEN_CONDITIONAL_COMMAND:
    return abstract_type_found(type, SHELL_ABSTRACT_CT);
  case SHELL_TOKEN_ARITHMETIC:
  case SHELL_TOKEN_ARITHMETIC_COMMAND:
    return abstract_type_found(type, SHELL_ABSTRACT_AR);

  default:
    break;
  }

  // For SHELL_TOKEN_COMMAND and SHELL_TOKEN_ARGUMENT, do path classification
  if (tok_type == SHELL_TOKEN_COMMAND || tok_type == SHELL_TOKEN_ARGUMENT) {
    // Check for quoted strings first, using logical source boundaries.
    size_t end = shell_source_skip_inline_continuations_backward(text, len);
    if (end && ((text[0] == '"' && text[end - 1] == '"') ||
                (text[0] == '\'' && text[end - 1] == '\''))) {
      return abstract_type_found(type, SHELL_ABSTRACT_STR);
    }
    // Check glob before path (path check catches relative paths with /)
    if (shell_source_word_has_glob(text, len)) {
      return abstract_type_found(type, SHELL_ABSTRACT_GB);
    }
    abstract_path_shape_t shape = abstract_path_shape(text, len);
    if (is_absolute_path(&shape)) {
      return abstract_type_found(type, SHELL_ABSTRACT_AP);
    }
    if (is_home_path(text, len)) {
      return abstract_type_found(type, SHELL_ABSTRACT_HP);
    }
    if (is_relative_path(&shape, text, len)) {
      return abstract_type_found(type, SHELL_ABSTRACT_RP);
    }
  }

  return false;
}

static bool abstract_store_byte(unsigned char byte, size_t position,
                                void *context) {
  ((char *)context)[position] = (char)byte;
  return true;
}

/* Decode a static word value into an owned string. *path stays NULL when the
 * word has no value (an unterminated quote); false reports resource failure.
 * open_quote and close_quote, when not NUL, are the quote characters in effect
 * at the start and the end of a fragment of a longer word: the fragment is
 * decoded as it reads inside that word, so a delimiter it merely borders is
 * not published as part of its value. */
static SHELL_NONNULL(1, 5, 6) bool abstract_decode_value(
    const char *text, size_t length, char open_quote, char close_quote,
    char **path, size_t *decoded_length) {
  *path = NULL;
  *decoded_length = 0;
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  if (!open_quote && !close_quote && length >= 32u && length < SIZE_MAX) {
    size_t i = 0;
    for (; i < length; ++i) {
      unsigned char c = (unsigned char)text[i];
      if (!c || c == '\'' || c == '"' || c == '\\' || c == '$' || c == '`' ||
          c == '<' || c == '>')
        break;
    }
    if (i == length) {
      SHELL_SOURCE_WORD_SCAN(length);
      if (shell_source_resource_error() != SHELL_OK)
        return false;
      char *value = malloc(length + 1);
      if (!value)
        return false;
      SHELL_SOURCE_WORD_SCAN(length);
      if (shell_source_resource_error() != SHELL_OK) {
        free(value);
        return false;
      }
      memcpy(value, text, length);
      value[length] = '\0';
      *path = value;
      *decoded_length = length;
      return true;
    }
  }
  char *framed = NULL;
  if (open_quote || close_quote) {
    if (length > SIZE_MAX - 2)
      return false;
    framed = malloc(length + 2);
    if (!framed)
      return false;
    size_t framed_length = 0;
    if (open_quote)
      framed[framed_length++] = open_quote;
    memcpy(framed + framed_length, text, length);
    framed_length += length;
    if (close_quote)
      framed[framed_length++] = close_quote;
    text = framed;
    length = framed_length;
  }
  size_t measured = 0;
  shell_process_status_t measure =
      shell_process_measure_word_value(text, length, &measured);
  bool ok = shell_source_resource_error() == SHELL_OK;
  if (ok && measure == SHELL_PROCESS_OK) {
    char *value = measured == SIZE_MAX ? NULL : malloc(measured + 1);
    size_t written = 0;
    if (value &&
        shell_process_write_word_value(text, length, value, measured,
                                       &written) == SHELL_PROCESS_OK &&
        written == measured) {
      value[written] = '\0';
      *path = value;
      *decoded_length = written;
    } else {
      free(value);
      ok = false;
    }
  }
  free(framed);
  return ok;
}

/* Store the decoded static value of a path word; `original` keeps the exact
 * spelling. A word that cannot be decoded retains its source spelling. A span
 * read inside double quotes (in_double) decodes by their rules; open_quote and
 * close_quote frame a fragment of a longer word, as abstract_decode_value
 * describes. */
static SHELL_NONNULL(1, 2) bool abstract_fill_path(
    shell_abstract_element_t *element, const char *text, size_t length,
    bool in_double, char open_quote, char close_quote) {
  size_t decoded_length = 0;
  char *path = NULL;
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  if (in_double) {
    path = malloc(length + 1);
    if (!path)
      return false;
    decoded_length =
        abstract_visit_double_quoted(text, length, abstract_store_byte, path);
    if (shell_source_resource_error() != SHELL_OK) {
      free(path);
      return false;
    }
    path[decoded_length] = '\0';
  } else {
    if (!abstract_decode_value(text, length, open_quote, close_quote, &path,
                               &decoded_length))
      return false;
    if (!path) {
      path = strndup(text, length);
      decoded_length = length;
      if (!path)
        return false;
    }
  }
  element->data.path.path = path;
  element->data.path.in_double_quotes = in_double;
  element->data.path.open_quote = open_quote;
  element->data.path.close_quote = close_quote;
  element->data.path.is_absolute = decoded_length != 0 && path[0] == '/';
  element->data.path.ends_with_slash =
      decoded_length != 0 && path[decoded_length - 1] == '/';
  return true;
}

/* --- BUILD ABSTRACTED COMMAND --- */

/**
 * Build the abstracted command string from sorted elements
 */
static shell_abstract_status_t
build_abstracted_command(const char *original, size_t original_length,
                         shell_abstract_element_t **elements,
                         size_t element_count, char **out) {
  *out = NULL;
  if (element_count == 0) {
    *out = strndup(original, original_length);
    return *out ? SHELL_ABSTRACT_OK : SHELL_ABSTRACT_ENOMEM;
  }

  /* Validate the internally generated, sorted spans before using offsets
   * for subtraction or pointer arithmetic. Count untouched bytes and
   * placeholders in the same pass. */
  size_t output_size = 1, last_end = 0;
  for (size_t i = 0; i < element_count; i++) {
    const shell_abstract_element_t *element = elements[i];
    if (element->start < last_end || element->end < element->start ||
        element->end > original_length)
      return SHELL_ABSTRACT_EPARSE;
    size_t gap = element->start - last_end;
    size_t replacement = strlen(element->abstraction);
    if (gap > SIZE_MAX - output_size ||
        replacement > SIZE_MAX - output_size - gap)
      return SHELL_ABSTRACT_EOVERFLOW;
    output_size += gap + replacement;
    last_end = element->end;
  }
  if (original_length - last_end > SIZE_MAX - output_size)
    return SHELL_ABSTRACT_EOVERFLOW;
  output_size += original_length - last_end;

  char *result = malloc(output_size);
  if (!result)
    return SHELL_ABSTRACT_ENOMEM;

  // Construct transformed output by merging original text and abstractions.
  size_t dst = 0;
  size_t src = 0;

  for (size_t i = 0; i < element_count; i++) {
    // Copy non-abstracted part before this element
    if (elements[i]->start > src) {
      size_t copy_len = elements[i]->start - src;
      memcpy(result + dst, original + src, copy_len);
      dst += copy_len;
    }

    // Insert abstraction
    size_t abbrev_len = strlen(elements[i]->abstraction);
    memcpy(result + dst, elements[i]->abstraction, abbrev_len);
    dst += abbrev_len;

    src = elements[i]->end;
  }

  // Copy remaining
  if (src < original_length) {
    memcpy(result + dst, original + src, original_length - src);
    dst += original_length - src;
  }

  result[dst] = '\0';
  *out = result;
  return SHELL_ABSTRACT_OK;
}

static void free_abstract_element(shell_abstract_element_t *elem) {
  if (!elem)
    return;
  free(elem->abstraction);
  free((void *)elem->original);
  switch (elem->type) {
  case SHELL_ABSTRACT_EV:
  case SHELL_ABSTRACT_PV:
  case SHELL_ABSTRACT_SV:
    free(elem->data.var.name);
    break;
  case SHELL_ABSTRACT_AP:
  case SHELL_ABSTRACT_RP:
  case SHELL_ABSTRACT_HP:
    free(elem->data.path.path);
    break;
  case SHELL_ABSTRACT_GB:
    free(elem->data.glob.pattern);
    break;
  case SHELL_ABSTRACT_CS:
  case SHELL_ABSTRACT_AR:
  case SHELL_ABSTRACT_CT:
  case SHELL_ABSTRACT_STR:
    free(elem->data.cmd_subst.content);
    break;
  default:
    break;
  }
  free(elem->expanded);
  free(elem);
}

/* Own the basic fields before doing any further lexical or allocation work.
 * In particular, do not inspect a fragment after its source copy failed. */
static SHELL_NONNULL(2) shell_abstract_element_t *abstract_element_create(
    shell_abstract_type_t type, const char *text, size_t length,
    size_t position, size_t index) {
  if (shell_source_resource_error() != SHELL_OK || length > SIZE_MAX - position)
    return NULL;
  shell_abstract_element_t *element = calloc(1, sizeof(*element));
  if (!element)
    return NULL;
  element->type = type;
  element->start = position;
  element->end = position + length;
  element->original = strndup(text, length);
  if (element->original) {
    element->abstraction = make_abstraction(type, index);
    if (element->abstraction)
      return element;
  }
  free_abstract_element(element);
  return NULL;
}

/* A lexer token is a complete shell word, not necessarily one atomic
 * expansion. Preserve that distinction in abstraction output: `/var/$APP`
 * contains an absolute-path prefix and a variable, while still representing
 * one argv word to the processor. */
static void compound_abstract_set_flag(shell_abstract_command_t *command,
                                       shell_abstract_type_t type) {
  if (type <= SHELL_ABSTRACT_SV) {
    command->has_variables = true;
    command->has_pos_vars = command->has_pos_vars || type == SHELL_ABSTRACT_PV;
    command->has_special_vars =
        command->has_special_vars || type == SHELL_ABSTRACT_SV;
    return;
  }

  command->has_paths = true;
  if (type == SHELL_ABSTRACT_AP) {
    command->has_abs_paths = true;
  } else if (type == SHELL_ABSTRACT_RP) {
    command->has_rel_paths = true;
  } else {
    command->has_home_paths = true;
  }
}

/* The tokenizer supplies a live token with an immutable source span. A fully
 * quoted lone variable keeps its whole-token display abstraction; composite
 * words expose independent parameters, substitutions, arithmetic expressions,
 * and ANSI-C strings. */
static SHELL_NONNULL(1) bool token_needs_compound_abstraction(
    const shell_token_t *tok) {
  size_t end =
      shell_source_skip_inline_continuations_backward(tok->start, tok->length);
  if (tok->type == SHELL_TOKEN_COMMAND || tok->type == SHELL_TOKEN_ARGUMENT) {
    shell_word_fragment_scan_t iterator = {0};
    shell_word_fragment_view_t span;
    while (shell_source_next_word_fragment(tok->start, tok->length, &iterator,
                                           &span))
      if ((span.kind != SHELL_WORD_FRAGMENT_COMMAND &&
           span.kind != SHELL_WORD_FRAGMENT_PROCESS) ||
          /* Quoted executable fragments can remain embedded in a mixed
           * lexical token. A whole quoted display string keeps its existing
           * enclosing STR element; other words expose the substitution. */
          (span.kind == SHELL_WORD_FRAGMENT_COMMAND && span.quote == '"' &&
           !(end && tok->start[0] == '"' && tok->start[end - 1] == '"')))
        return true;
    return false;
  }
  if (tok->type != SHELL_TOKEN_VARIABLE_QUOTED || end < 2 ||
      tok->start[0] != '"' || tok->start[end - 1] != '"')
    return false;
  shell_source_variable_scan_t scan = {0};
  size_t start = 0, after = 0;
  if (!shell_source_next_variable_expansion(tok->start, tok->length, &scan,
                                            &start, &after))
    return false;
  return start != 1 || after != end - 1 ||
         shell_source_next_variable_expansion(tok->start, tok->length, &scan,
                                              &start, &after);
}

/* Without pathname expansion a pattern token contains literal pattern bytes.
 * Use ordinary fragment inspection to expose any active expansions. */
static const shell_token_t *
abstract_literal_pattern_token(const shell_token_t *token, bool suppress_glob,
                               shell_token_t *projected) {
  if (suppress_glob &&
      (token->type == SHELL_TOKEN_GLOB || token->type == SHELL_TOKEN_EXTGLOB)) {
    *projected = *token;
    projected->type = SHELL_TOKEN_ARGUMENT;
    return projected;
  }
  return token;
}

typedef struct {
  shell_abstract_element_t **items;
  size_t count, capacity;
  shell_abstract_status_t failure;
} abstract_element_builder_t;

static SHELL_NONNULL(1) bool abstract_element_slot(
    abstract_element_builder_t *builder) {
  if (builder->count < builder->capacity)
    return true;
  builder->failure = SHELL_ABSTRACT_EOVERFLOW;
  return false;
}

/* The count pass reserves a free element slot. type is a variable or path
 * kind in [SHELL_ABSTRACT_EV, SHELL_ABSTRACT_HP], with a matching source span.
 * in_double marks a path span read inside double quotes; open_quote and
 * close_quote frame a path span as abstract_fill_path describes. */
static SHELL_NONNULL(1, 2, 4, 11) bool compound_abstract_append(
    shell_abstract_command_t *command, abstract_element_builder_t *builder,
    shell_abstract_type_t type, const char *text, size_t length,
    size_t position, bool is_quoted, bool in_double, char open_quote,
    char close_quote, size_t indices[SHELL_ABSTRACT_HP + 1]) {
  if (shell_source_resource_error() != SHELL_OK ||
      !abstract_element_slot(builder))
    return false;
  size_t index = ++indices[type];
  shell_abstract_element_t *element =
      abstract_element_create(type, text, length, position, index);
  if (!element)
    return false;
  if (type <= SHELL_ABSTRACT_SV) {
    shell_abstract_variable_info_t variable = {0};
    if (!abstract_variable_info(text, length, &variable)) {
      free_abstract_element(element);
      return false;
    }
    bool has_static_name = false;
    element->data.var.name =
        abstract_variable_name_copy(text, length, &has_static_name);
    element->data.var.is_braced = variable.is_braced;
    element->data.var.is_quoted = is_quoted;
    if (has_static_name && !element->data.var.name) {
      free_abstract_element(element);
      return false;
    }
  } else {
    if (!abstract_fill_path(element, text, length, in_double, open_quote,
                            close_quote)) {
      free_abstract_element(element);
      return false;
    }
  }

  if (shell_source_resource_error() != SHELL_OK) {
    free_abstract_element(element);
    return false;
  }
  builder->items[builder->count++] = element;
  compound_abstract_set_flag(command, type);
  return true;
}

/* text is one validated, balanced command/process/arithmetic substitution,
 * backtick, or quoted string span. Only the opener is inspected; the caller
 * owns the matching close. Content remains raw source, excluding delimiters
 * and any physical continuations between the opener's logical punctuation. */
static SHELL_NONNULL(1, 4, 5) bool abstract_fragment_content_span(
    const char *text, size_t length, shell_abstract_type_t type, size_t *start,
    size_t *end) {
  if (length < 2 || shell_source_resource_error() != SHELL_OK)
    return false;
  size_t body = 1;
  if (text[0] != '`' && text[0] != '\'' && text[0] != '"') {
    size_t open = shell_source_logical_following(text, length, 0);
    /* A refused logical lookahead returns length, not an opener. Check
     * before inspecting the byte, even though the token was prevalidated. */
    if (open >= length || shell_source_resource_error() != SHELL_OK)
      return false;
    if (text[0] == '$' && text[open] == '(') {
      size_t next = shell_source_logical_following(text, length, open);
      if (shell_source_resource_error() != SHELL_OK)
        return false;
      if (next < length && text[next] == '(')
        open = next;
    }
    SHELL_SOURCE_WORD_SCAN(open);
    body = open + 1;
  }
  size_t close = length - 1;
  if (type == SHELL_ABSTRACT_AR) {
    /* Arithmetic's logical closing pair may span a continuation. */
    size_t before_second =
        shell_source_skip_inline_continuations_backward(text, close);
    SHELL_SOURCE_WORD_SCAN(length - before_second);
    if (!before_second)
      return false;
    close = before_second - 1;
  }
  if (shell_source_resource_error() != SHELL_OK || body > close)
    return false;
  *start = body;
  *end = close;
  return true;
}

/* The balanced fragment's type is CS, AR, CT or STR. Its payload may be empty;
 * successful extraction always returns an owned string. */
static SHELL_NONNULL(1) char *abstract_fragment_content_copy(
    const char *text, size_t length, shell_abstract_type_t type) {
  if (shell_source_resource_error() != SHELL_OK)
    return NULL;
  if (type == SHELL_ABSTRACT_CT) {
    shell_conditional_t condition = shell_conditional_parse(text, length, 0);
    if (shell_source_resource_error() != SHELL_OK)
      return NULL;
    return strndup(text + condition.content, condition.end - condition.content);
  }
  if (type == SHELL_ABSTRACT_STR)
    length = shell_source_skip_inline_continuations_backward(text, length);
  size_t start, end;
  if (!abstract_fragment_content_span(text, length, type, &start, &end))
    return NULL;
  return strndup(text + start, end - start);
}

/* A balanced substitution, arithmetic or ANSI-C string span from the iterator,
 * with room in elements for one entry. type is CS, AR or STR. */
static SHELL_NONNULL(1, 2, 3, 7) bool compound_abstract_append_fragment(
    shell_abstract_command_t *command, abstract_element_builder_t *builder,
    const char *text, size_t length, size_t position,
    shell_abstract_type_t type, size_t *index) {
  if (shell_source_resource_error() != SHELL_OK ||
      !abstract_element_slot(builder))
    return false;
  shell_abstract_element_t *element =
      abstract_element_create(type, text, length, position, ++*index);
  if (!element)
    return false;
  element->data.cmd_subst.content =
      abstract_fragment_content_copy(text, length, type);
  if (!element->data.cmd_subst.content) {
    free_abstract_element(element);
    return false;
  }
  builder->items[builder->count++] = element;
  if (type == SHELL_ABSTRACT_STR)
    command->has_strings = true;
  else if (type == SHELL_ABSTRACT_CS)
    command->has_cmd_subst = true;
  else
    command->has_arithmetic = true;
  return true;
}

/* A region is a preframed word or arithmetic expression, not a command list.
 * Do not accumulate variable/arithmetic flags from executable child bodies. */
static SHELL_NONNULL(1, 2) void abstract_region_features(
    shell_abstract_command_t *command, const char *text, size_t length,
    bool arithmetic, bool redirect_operand) {
  shell_source_substitution_scan_t scan = {
      .scope = {.arithmetic_scope = arithmetic,
                .suppress_process = arithmetic}};
  command->has_arithmetic |= arithmetic;
  size_t start, after;
  shell_source_substitution_kind_t kind;
  while (shell_source_next_executable_substitution(text, length, &scan, &start,
                                                   &after, &kind) ==
         SHELL_SOURCE_SCAN_FOUND)
    command->has_cmd_subst = true;
  if (!redirect_operand) {
    command->has_variables |= scan.has_variables;
    command->has_pos_vars |= scan.has_positional;
    command->has_special_vars |= scan.has_special;
    command->has_arithmetic |= scan.has_arithmetic;
  }
}

/* Features use the construct's borrowed expansion regions. Redirect operands
 * retain ordinary-word context even when their diagnostic token has a special
 * type. Each executable child remains a separate shell inspection. */
static SHELL_NONNULL(1, 2) void abstract_word_features(
    shell_abstract_command_t *command, const shell_token_t *token,
    bool redirect_operand, bool suppress_glob) {
  shell_token_regions_t regions;
  if (!redirect_operand && token->type == SHELL_TOKEN_CONDITIONAL_COMMAND) {
    shell_conditional_t condition =
        shell_conditional_parse(token->start, token->length, 0);
    command->has_globs |= (condition.features & SHELL_FEAT_GLOBS) != 0;
    regions = shell_conditional_regions(token->start, &condition);
  } else if (!redirect_operand) {
    regions = shell_token_regions(token, true);
  } else {
    regions = (shell_token_regions_t){
        .regions = {{token->start, token->length, SHELL_TOKEN_REGION_WORD}},
        .count = 1};
  }
  if (!redirect_operand && !suppress_glob &&
      (token->type == SHELL_TOKEN_COMMAND ||
       token->type == SHELL_TOKEN_ARGUMENT ||
       token->type == SHELL_TOKEN_VARIABLE ||
       token->type == SHELL_TOKEN_VARIABLE_QUOTED))
    command->has_globs |=
        shell_source_word_has_parameter_value_glob(token->start, token->length);
  for (unsigned i = 0; i < regions.count; ++i) {
    const shell_token_region_t *region = &regions.regions[i];
    abstract_region_features(command, region->text, region->length,
                             region->context == SHELL_TOKEN_REGION_ARITHMETIC,
                             redirect_operand);
  }
}

/* One literal span of a composite word, as a path element reads it. */
typedef struct {
  size_t start, end;
  shell_abstract_type_t type;
  bool in_double;
  /* Quote characters in effect where the span's text begins and ends, as its
   * decoding needs them; NUL when the span begins or ends outside quotes. */
  char open_quote, close_quote;
} compound_abstract_literal_t;

/* A quote character that merely closes the quotation of the neighboring
 * expansion at the start of a span, or opens it at the end, is a delimiter
 * and not part of the span's value. The span keeps the other bytes, and the
 * delimiters stay between the elements in the abstracted command. */
static SHELL_NONNULL(1) bool abstract_delimiter_is_escaped(const char *text,
                                                           size_t start,
                                                           size_t position) {
  size_t slashes = 0;
  while (position > start && text[position - 1] == '\\') {
    slashes++;
    position--;
  }
  return slashes % 2 != 0;
}

/* Decide whether the literal span [start, end) of a composite word is
 * path-shaped and fill in its view. begin_quote and end_quote are the quote
 * states where the span begins and ends, as supplied by the span iterator;
 * start <= end <= token->length. A tilde starts an expansion only at the
 * start of the word, never after another fragment of it. The count and
 * emission passes share this function, so a final path suffix cannot be
 * displayed without a matching abstraction element. */
static SHELL_NONNULL(1, 7) bool compound_abstract_literal_view(
    const shell_token_t *token, size_t start, size_t end, char begin_quote,
    char end_quote, bool home_prefix, compound_abstract_literal_t *literal) {
  size_t word_offset = start;
  if (start == end)
    return false;

  /* A quote adjacent to an expansion can merely close or open the
   * neighboring fragment. Leave those delimiters in diagnostic text. */
  if (begin_quote && token->start[start] == begin_quote) {
    start++;
    begin_quote = 0;
  }
  if (end_quote && start < end && token->start[end - 1] == end_quote &&
      !abstract_delimiter_is_escaped(token->start, start, end - 1)) {
    end--;
    end_quote = 0;
  }
  if (start == end)
    return false;

  /* An escaped double quote does not change quotation state. Identify a
   * homogeneous double-quoted fragment, even when the complete token has
   * mixed quotation. Strip only its actual surrounding delimiters. */
  size_t inner_start = start, inner_end = end;
  char inner_begin = begin_quote, inner_finish = end_quote;
  if (!inner_begin && token->start[inner_start] == '"') {
    inner_start++;
    inner_begin = '"';
  }
  if (!inner_finish && inner_start < inner_end &&
      token->start[inner_end - 1] == '"' &&
      !abstract_delimiter_is_escaped(token->start, inner_start,
                                     inner_end - 1)) {
    inner_end--;
    inner_finish = '"';
  }
  bool in_double = inner_begin == '"' && inner_finish == '"';
  for (size_t i = inner_start; in_double && i < inner_end; ++i)
    if (token->start[i] == '"' &&
        !abstract_delimiter_is_escaped(token->start, inner_start, i))
      in_double = false;
  if (in_double) {
    *literal = (compound_abstract_literal_t){
        .start = inner_start, .end = inner_end, .in_double = true};
    return inner_start < inner_end &&
           abstract_double_quoted_path_type(token->start + inner_start,
                                            inner_end - inner_start,
                                            &literal->type);
  }

  /* Classify by decoded bytes in the original quote context, not by an
   * unterminated raw fragment's fallback spelling. These literal intervals
   * contain no expansion fragments; the shared literal step also retains
   * quote protection for pattern punctuation. */
  *literal = (compound_abstract_literal_t){.start = start,
                                           .end = end,
                                           .open_quote = begin_quote,
                                           .close_quote = end_quote};
  const char *text = token->start + start;
  size_t length = end - start;
  if (!begin_quote && !end_quote && shell_source_word_has_glob(text, length))
    return false;
  abstract_path_shape_t shape = {0};
  shell_source_glob_scan_t glob = {0};
  char quote = begin_quote;
  for (size_t i = 0; i < length;) {
    unsigned char byte;
    bool protected_byte;
    if (shell_word_literal_step(text, length, &i, &quote, &byte,
                                &protected_byte)) {
      if ((!protected_byte && (byte == '*' || byte == '?')) ||
          shell_source_glob_scan_step(&glob, byte, protected_byte))
        return false;
      abstract_path_shape_byte(byte, shape.length, &shape);
    }
  }
  if (is_absolute_path(&shape))
    literal->type = SHELL_ABSTRACT_AP;
  else if (!begin_quote && is_home_path(text, length)) {
    if (word_offset == 0 && home_prefix)
      literal->type = SHELL_ABSTRACT_HP;
    else if (shape.has_slash)
      literal->type = SHELL_ABSTRACT_RP;
    else
      return false;
  } else if (is_relative_path(&shape, begin_quote ? NULL : text,
                              begin_quote ? 0 : length))
    literal->type = SHELL_ABSTRACT_RP;
  else
    return false;
  return true;
}

/* Emit the path element of a literal span of a composite word, if it has one.
 * start <= end <= token->length; begin_quote and end_quote are the quote
 * states at the span's ends. The count pass reserves any entry. */
static SHELL_NONNULL(1, 2, 3, 9) bool compound_abstract_append_literal(
    shell_abstract_command_t *command, abstract_element_builder_t *builder,
    const shell_token_t *token, size_t start, size_t end, char begin_quote,
    char end_quote, bool home_prefix, size_t indices[SHELL_ABSTRACT_HP + 1]) {
  compound_abstract_literal_t literal;
  return !compound_abstract_literal_view(token, start, end, begin_quote,
                                         end_quote, home_prefix, &literal) ||
         compound_abstract_append(
             command, builder, literal.type, token->start + literal.start,
             literal.end - literal.start, token->position + literal.start,
             token->is_quoted, literal.in_double, literal.open_quote,
             literal.close_quote, indices);
}

/* start <= end <= token->length and the quotes, as supplied by the span
 * iterator. */
static SHELL_NONNULL(1, 7) bool compound_abstract_count_literal(
    const shell_token_t *token, size_t start, size_t end, char begin_quote,
    char end_quote, bool home_prefix, size_t *count) {
  compound_abstract_literal_t literal;
  if (!compound_abstract_literal_view(token, start, end, begin_quote, end_quote,
                                      home_prefix, &literal))
    return true;
  if (*count == SIZE_MAX)
    return false;
  (*count)++;
  return true;
}

/* Count exactly the elements emitted for a composite shell word. The
 * allocation pass must follow the same fragment rules as emission: a single
 * word such as `/a/$X/b/$Y/c` produces three path fragments and two variables,
 * not merely one token plus two expansions. */
static SHELL_NONNULL(1, 3) bool compound_abstract_element_count(
    const shell_token_t *token, bool home_prefix, size_t *count) {

  size_t total = 0;
  size_t literal_start = 0;
  bool found_span = false;
  char quote = 0, literal_quote = 0;
  shell_word_fragment_scan_t iterator = {0};
  shell_word_fragment_view_t span;
  while (shell_source_next_word_fragment(token->start, token->length, &iterator,
                                         &span)) {
    quote = iterator.quote;
    if (!compound_abstract_count_literal(token, literal_start, span.start,
                                         literal_quote, quote, home_prefix,
                                         &total))
      return false;
    if (total == SIZE_MAX)
      return false;
    total++;
    found_span = true;
    literal_start = span.after;
    literal_quote = quote;
  }
  if (found_span && !compound_abstract_count_literal(
                        token, literal_start, token->length, literal_quote,
                        iterator.quote, home_prefix, &total))
    return false;
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  *count = total;
  return true;
}

/* The lexical token may end at a nested expansion. A home prefix is a
 * property of the entire containing word, not that token's temporary end. */
static SHELL_NONNULL(1, 2) bool abstract_token_home_prefix(
    const shell_token_t *token, const shell_lex_word_view_t *word) {
  return token->length && token->start[0] == '~' &&
         token->position == word->span.position &&
         has_expanding_tilde_prefix(word->span.start, word->span.length);
}

/* Case patterns do not enter the abstraction token stream. Inspect the
 * individual alternatives for active glob syntax. */
static SHELL_NONNULL(1, 2, 3) void abstract_case_features(
    shell_abstract_command_t *command, const char *source,
    const shell_parse_result_t *parsed) {
  for (uint16_t i = 0; i < parsed->case_clause_count; ++i) {
    const shell_case_clause_t *clause = &parsed->case_clauses[i];
    size_t end = clause->body_start - 1; /* excludes closing ')' */
    size_t start = shell_source_skip_inline_continuations(
        source, end, clause->patterns_start);
    while (start < end) {
      size_t after;
      if (!shell_source_skip_shell_word(source, end, start, &after))
        break;
      command->has_globs |=
          shell_source_word_glob_kinds(source + start, after - start) != 0;
      size_t separator =
          shell_source_skip_inline_continuations(source, end, after);
      if (separator == end)
        break;
      start =
          shell_source_skip_inline_continuations(source, end, separator + 1);
    }
  }
}

/* A compound tail may already be present on its final lexical record. Do
 * not emit its redirect targets twice. Records and tokens are source ordered.
 */
static bool abstract_retained_redirect(const shell_command_t *commands,
                                       size_t count, size_t position) {
  size_t lo = 0, hi = count;
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2;
    if (commands[mid].start_pos <= position)
      lo = mid + 1;
    else
      hi = mid;
  }
  if (lo == 0 || commands[lo - 1].end_pos <= position)
    return false;
  const shell_command_t *record = &commands[lo - 1];
  lo = 0;
  hi = record->token_count;
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2;
    if (record->tokens[mid].position < position)
      lo = mid + 1;
    else
      hi = mid;
  }
  return lo < record->token_count && record->tokens[lo].position == position &&
         shell_token_type_is_redirection(record->tokens[lo].type);
}

/* The complete parse retains compound-owned words that deliberately do not
 * belong to any simple-command record. Give the abstraction passes the same
 * lexical fragments without changing the public allocating tokenizer's argv
 * projection. The bounds come from the already validated source. */
static SHELL_NONNULL(1, 4) shell_abstract_status_t
    abstract_append_record(const char *source, size_t start, size_t end,
                           shell_command_t *record) {
  shell_tokenizer_state_t lexer;
  shell_tokenizer_init_prechecked(&lexer, source, end);
  lexer.position = start;
  lexer.lexical_command_position = false;
  lexer.lexical_prefix = 0;
  record->start_pos = start;
  record->end_pos = end;
  size_t capacity = 0;
  shell_token_t token;
  while (shell_tokenizer_next_unstructured(&lexer, &token)) {
    if (shell_source_resource_error() != SHELL_OK)
      break;
    if (shell_source_is_escaped_line_ending(source, token.position,
                                            token.position + token.length))
      continue;
    if (record->token_count == capacity) {
      if (capacity > SIZE_MAX / 2 / sizeof(*record->tokens))
        return SHELL_ABSTRACT_EOVERFLOW;
      capacity = capacity ? capacity * 2 : 8;
      shell_token_t *tokens =
          realloc(record->tokens, capacity * sizeof(*tokens));
      if (!tokens)
        return SHELL_ABSTRACT_ENOMEM;
      record->tokens = tokens;
    }
    record->tokens[record->token_count++] = token;
  }
  return abstract_resource_status();
}

/* The groups are retained in opening-delimiter order. Advance past each
 * selector once per pass through the sorted abstraction records. */
static SHELL_NONNULL(1, 2, 3) bool abstract_case_selector(
    const shell_parse_result_t *parsed, const shell_command_t *record,
    uint32_t *group_index) {
  while (*group_index < parsed->group_count) {
    const shell_group_t *group = &parsed->groups[*group_index];
    if (group->kind == SHELL_GROUP_CASE &&
        group->case_selector_start >= record->start_pos)
      return group->case_selector_start == record->start_pos;
    ++*group_index;
  }
  return false;
}

static int abstract_compare_records(const void *left, const void *right) {
  size_t a = ((const shell_command_t *)left)->start_pos;
  size_t b = ((const shell_command_t *)right)->start_pos;
  return (a > b) - (a < b);
}

static SHELL_NONNULL(1, 3, 4, 5) shell_abstract_status_t
    abstract_retain_compound_words(const char *source, size_t length,
                                   const shell_parse_result_t *parsed,
                                   shell_command_t **commands, size_t *count) {
  if (shell_source_resource_error() != SHELL_OK)
    return abstract_resource_status();
  if (!parsed->group_count)
    return SHELL_ABSTRACT_OK;
  size_t original_count = *count;
  size_t extra = 2 * (size_t)parsed->group_count;
  if (original_count > SIZE_MAX / sizeof(**commands) - extra)
    return SHELL_ABSTRACT_EOVERFLOW;
  shell_command_t *records =
      realloc(*commands, (original_count + extra) * sizeof(*records));
  if (!records)
    return SHELL_ABSTRACT_ENOMEM;
  *commands = records;
  for (uint32_t i = 0; i < parsed->group_count; i++) {
    const shell_group_t *group = &parsed->groups[i];
    if (group->kind == SHELL_GROUP_CASE) {
      shell_command_t *record = &records[(*count)++];
      *record = (shell_command_t){0};
      shell_abstract_status_t status = abstract_append_record(
          source, group->case_selector_start,
          (size_t)group->case_selector_start + group->case_selector_length,
          record);
      if (status != SHELL_ABSTRACT_OK)
        return status;
    }
    size_t tail_end =
        shell_source_parse_compound_tail(source, length, group->end)
            .redirect_end;
    if (shell_source_resource_error() != SHELL_OK)
      return abstract_resource_status();
    if (tail_end == group->end)
      continue;
    size_t start =
        shell_source_skip_inline_continuations(source, tail_end, group->end);
    if (shell_source_resource_error() != SHELL_OK)
      return abstract_resource_status();
    if (abstract_retained_redirect(records, original_count, start))
      continue;

    shell_command_t *record = &records[(*count)++];
    *record = (shell_command_t){0};
    shell_abstract_status_t status =
        abstract_append_record(source, start, tail_end, record);
    if (status != SHELL_ABSTRACT_OK)
      return status;
  }
  if (*count != original_count)
    shell_sort_inplace(records, *count, sizeof(*records),
                       abstract_compare_records);
  return SHELL_ABSTRACT_OK;
}

/* --- MAIN ABSTRACTION FUNCTION --- */

static shell_abstract_status_t
abstract_command_parse_impl(const char *command, size_t command_length,
                            const shell_parse_result_t *parsed,
                            shell_abstract_command_t **out) {
  *out = NULL;

  /* The public adapter validated this immutable source list. Construct its
   * borrowed lexical view without repeating recursive grammar validation. */
  shell_command_t *cmds = NULL;
  size_t cmd_count = 0;

  switch (shell_tokenize_prevalidated_commands(
      command, command_length, true, &cmds, &cmd_count, true, NULL, NULL)) {
  case SHELL_TOKENIZE_OK:
    break;
  case SHELL_TOKENIZE_EINPUT:
    return SHELL_ABSTRACT_EINPUT;
  case SHELL_TOKENIZE_ENOMEM:
    return SHELL_ABSTRACT_ENOMEM;
  case SHELL_TOKENIZE_EOVERFLOW:
    return SHELL_ABSTRACT_EOVERFLOW;
  case SHELL_TOKENIZE_BLANK:
    return SHELL_ABSTRACT_BLANK;
  case SHELL_TOKENIZE_EPARSE:
  default:
    return SHELL_ABSTRACT_EPARSE;
  }

  if (cmd_count != 0 && cmds[0].token_count == 0) {
    shell_commands_free(cmds, cmd_count);
    return SHELL_ABSTRACT_EPARSE;
  }
  shell_abstract_status_t compound_status = abstract_retain_compound_words(
      command, command_length, parsed, &cmds, &cmd_count);
  if (compound_status != SHELL_ABSTRACT_OK) {
    shell_commands_free(cmds, cmd_count);
    return compound_status;
  }

  // Allocate output structure for the transformed command result.
  shell_abstract_command_t *abst = calloc(1, sizeof(shell_abstract_command_t));
  if (!abst) {
    shell_commands_free(cmds, cmd_count);
    return SHELL_ABSTRACT_ENOMEM;
  }

  abst->original = strndup(command, command_length);
  if (!abst->original) {
    shell_commands_free(cmds, cmd_count);
    free(abst);
    return SHELL_ABSTRACT_ENOMEM;
  }

  // Count abstractable tokens first
  size_t max_elements = 0;
  shell_abstract_status_t count_status = SHELL_ABSTRACT_EOVERFLOW;
  uint32_t selector_group = 0;
  for (size_t c = 0; c < cmd_count; c++) {
    if (cmds[c].token_count > SIZE_MAX - max_elements)
      goto count_failed;
    max_elements += cmds[c].token_count;
    /* An expandable heredoc body is not a token of its command; the
     * tokenizer reports its executable substitutions. */
    abst->has_cmd_subst |= cmds[c].has_subshells;
    shell_lex_word_iterator_t words;
    shell_lex_word_iterator_init(&words, &cmds[c]);
    bool selector = abstract_case_selector(parsed, &cmds[c], &selector_group);
    if (selector)
      words.prefix_open = false;
    shell_lex_word_view_t word = {0};
    for (size_t i = 0; i < cmds[c].token_count; i++) {
      if (i == word.after)
        (void)shell_lex_word_next(&words, &word);
      shell_token_t projected;
      bool suppress_glob =
          selector || shell_lex_word_suppresses_pathname(&word);
      const shell_token_t *token = abstract_literal_pattern_token(
          &cmds[c].tokens[i], suppress_glob, &projected);
      /* Use the emission predicate, including multi-expansion quoted words.
       * Filtering only COMMAND/ARGUMENT undercounts VARIABLE_QUOTED tokens. */
      bool compound = token_needs_compound_abstraction(token);
      if (shell_source_resource_error() != SHELL_OK)
        goto count_failed;
      if (!compound)
        continue;
      size_t compound_elements = 0;
      if (!compound_abstract_element_count(
              token, abstract_token_home_prefix(token, &word),
              &compound_elements) ||
          compound_elements == 0 ||
          compound_elements - 1 > SIZE_MAX - max_elements)
        goto count_failed;
      /* `max_elements` already includes this lexical token. Replace that one
       * slot with the exact number of sub-elements that emission will append.
       */
      max_elements += compound_elements - 1;
    }
  }
  if (shell_source_resource_error() != SHELL_OK ||
      max_elements > SIZE_MAX / sizeof(shell_abstract_element_t *))
    goto count_failed;
  shell_abstract_element_t **elements =
      max_elements ? calloc(max_elements, sizeof(*elements)) : NULL;

  if (max_elements && !elements) {
    count_status = SHELL_ABSTRACT_ENOMEM;
    goto count_failed;
  }

  // Indices for each abstract type
  size_t idx_ct = 0;
  size_t idx_ev = 0, idx_pv = 0, idx_sv = 0;
  size_t idx_ap = 0, idx_rp = 0, idx_hp = 0;
  size_t idx_gb = 0, idx_cs = 0, idx_ar = 0, idx_str = 0, idx_rd = 0;
  size_t compound_indices[SHELL_ABSTRACT_HP + 1] = {0};

  abstract_element_builder_t builder = {.items = elements,
                                        .capacity = max_elements,
                                        .failure = SHELL_ABSTRACT_ENOMEM};
  bool allocation_failed = false;

  // Process every command stage. Token positions remain absolute offsets into
  // the original expression, so one sorted element list can represent the
  // complete pipeline or conditional sequence.
  selector_group = 0;
  for (size_t c = 0; c < cmd_count; c++) {
    shell_command_t *cmd = &cmds[c];
    shell_lex_word_iterator_t words;
    shell_lex_word_iterator_init(&words, cmd);
    bool selector = abstract_case_selector(parsed, cmd, &selector_group);
    if (selector) {
      words.prefix_open = false;
      abstract_region_features(abst, command + cmd->start_pos,
                               cmd->end_pos - cmd->start_pos, false, false);
    }
    shell_lex_word_view_t word = {0};
    bool redirect_operand = false;
    for (size_t i = 0; i < cmd->token_count; i++) {
      const shell_token_t *tok = &cmd->tokens[i];
      if (i == word.after) {
        (void)shell_lex_word_next(&words, &word);
        redirect_operand = false;
        if (word.role == SHELL_LEX_ROLE_REDIRECT_OPERAND) {
          const shell_token_t *op = &cmd->tokens[word.first - 1];
          redirect_operand = redirection_consumes_operand(op) ||
                             (redirection_is_legacy_output(op) &&
                              shell_process_classify_legacy_output_target(
                                  word.span.start, word.span.length) ==
                                  SHELL_PROCESS_LEGACY_REDIRECT_PATH);
        }
        /* Bracket syntax can span several lexical fragments, including an
         * executable substitution. Inspect the containing argument once. */
        if (!abst->has_globs && !selector && !redirect_operand &&
            word.after > word.first + 1 && word.role != SHELL_LEX_ROLE_SYNTAX &&
            word.span.type != SHELL_TOKEN_ARRAY_ASSIGNMENT &&
            !shell_lex_word_suppresses_pathname(&word))
          abst->has_globs |=
              shell_source_word_has_glob(word.span.start, word.span.length);
      }
      if (shell_source_resource_error() != SHELL_OK) {
        allocation_failed = true;
        break;
      }
      if (shell_token_type_is_redirection(tok->type)) {
        abst->has_redirects = true;
        continue;
      }
      if (redirect_operand) {
        tok = &word.span;
        i = word.after - 1;
      }

      shell_token_t projected;
      bool suppress_glob =
          selector || shell_lex_word_suppresses_pathname(&word);
      tok = abstract_literal_pattern_token(tok, suppress_glob, &projected);

      /* A simple word may combine a literal path prefix with one or more
       * parameters. Extract those spans independently without turning the
       * containing argv word into separate shell tokens. */
      if (!redirect_operand && token_needs_compound_abstraction(tok)) {
        if (!selector)
          abstract_word_features(abst, tok, false, suppress_glob);
        bool home_prefix = abstract_token_home_prefix(tok, &word);
        compound_indices[SHELL_ABSTRACT_EV] = idx_ev;
        compound_indices[SHELL_ABSTRACT_PV] = idx_pv;
        compound_indices[SHELL_ABSTRACT_SV] = idx_sv;
        compound_indices[SHELL_ABSTRACT_AP] = idx_ap;
        compound_indices[SHELL_ABSTRACT_RP] = idx_rp;
        compound_indices[SHELL_ABSTRACT_HP] = idx_hp;
        bool compound = false;
        size_t literal_start = 0;
        char quote = 0, literal_quote = 0;
        shell_word_fragment_scan_t iterator = {0};
        shell_word_fragment_view_t span;
        while (shell_source_next_word_fragment(tok->start, tok->length,
                                               &iterator, &span)) {
          quote = iterator.quote;
          if (!compound_abstract_append_literal(
                  abst, &builder, tok, literal_start, span.start, literal_quote,
                  quote, home_prefix, compound_indices)) {
            allocation_failed = true;
            break;
          }

          if (span.kind == SHELL_WORD_FRAGMENT_PARAMETER) {
            shell_abstract_variable_info_t variable = {0};
            if (!abstract_variable_info(tok->start + span.start,
                                        span.after - span.start, &variable) ||
                !compound_abstract_append(
                    abst, &builder, variable.type, tok->start + span.start,
                    span.after - span.start, tok->position + span.start,
                    quote == '"', false, '\0', '\0', compound_indices)) {
              allocation_failed = true;
              break;
            }
          } else if (!compound_abstract_append_fragment(
                         abst, &builder, tok->start + span.start,
                         span.after - span.start, tok->position + span.start,
                         span.kind == SHELL_WORD_FRAGMENT_ANSI_C
                             ? SHELL_ABSTRACT_STR
                         : span.kind == SHELL_WORD_FRAGMENT_ARITHMETIC
                             ? SHELL_ABSTRACT_AR
                             : SHELL_ABSTRACT_CS,
                         span.kind == SHELL_WORD_FRAGMENT_ANSI_C ? &idx_str
                         : span.kind == SHELL_WORD_FRAGMENT_ARITHMETIC
                             ? &idx_ar
                             : &idx_cs)) {
            allocation_failed = true;
            break;
          }
          compound = true;
          literal_start = span.after;
          literal_quote = quote;
        }
        if (shell_source_resource_error() != SHELL_OK)
          allocation_failed = true;
        if (compound && !allocation_failed &&
            !compound_abstract_append_literal(
                abst, &builder, tok, literal_start, tok->length, literal_quote,
                iterator.quote, home_prefix, compound_indices))
          allocation_failed = true;
        if (allocation_failed)
          break;
        if (compound) {
          idx_ev = compound_indices[SHELL_ABSTRACT_EV];
          idx_pv = compound_indices[SHELL_ABSTRACT_PV];
          idx_sv = compound_indices[SHELL_ABSTRACT_SV];
          idx_ap = compound_indices[SHELL_ABSTRACT_AP];
          idx_rp = compound_indices[SHELL_ABSTRACT_RP];
          idx_hp = compound_indices[SHELL_ABSTRACT_HP];
          redirect_operand = false;
          continue;
        }
      }

      // Get abstract type for this token
      shell_abstract_type_t ab_type = SHELL_ABSTRACT_REDIR;
      bool abstractable =
          redirect_operand ||
          try_abstract_type(tok->type, tok->start, tok->length, &ab_type);
      if (abstractable && !selector)
        abstract_word_features(abst, tok, redirect_operand, suppress_glob);
      if (suppress_glob && ab_type == SHELL_ABSTRACT_GB)
        abstractable = false;
      redirect_operand = false;

      if (!abstractable)
        continue; // Not abstractable

      /* A tilde expands only at the start of a word. A nonexpanding
       * tilde suffix is path-shaped only when it contains a slash. */
      if (ab_type == SHELL_ABSTRACT_HP &&
          (i != word.first || !abstract_token_home_prefix(tok, &word))) {
        if (!abstract_path_shape(tok->start, tok->length).has_slash)
          continue;
        ab_type = SHELL_ABSTRACT_RP;
      }

      // Determine index
      size_t idx = 0;
      switch (ab_type) {
      case SHELL_ABSTRACT_EV:
        idx = ++idx_ev;
        break;
      case SHELL_ABSTRACT_PV:
        idx = ++idx_pv;
        break;
      case SHELL_ABSTRACT_SV:
        idx = ++idx_sv;
        break;
      case SHELL_ABSTRACT_AP:
        idx = ++idx_ap;
        break;
      case SHELL_ABSTRACT_RP:
        idx = ++idx_rp;
        break;
      case SHELL_ABSTRACT_HP:
        idx = ++idx_hp;
        break;
      case SHELL_ABSTRACT_GB:
        idx = ++idx_gb;
        break;
      case SHELL_ABSTRACT_CS:
        idx = ++idx_cs;
        break;
      case SHELL_ABSTRACT_CT:
        idx = ++idx_ct;
        break;
      case SHELL_ABSTRACT_AR:
        idx = ++idx_ar;
        break;
      case SHELL_ABSTRACT_STR:
        idx = ++idx_str;
        break;
      case SHELL_ABSTRACT_REDIR:
        idx = ++idx_rd;
        break;
      default:
        continue;
      }

      if (shell_source_resource_error() != SHELL_OK) {
        allocation_failed = true;
        break;
      }

      if (!abstract_element_slot(&builder)) {
        allocation_failed = true;
        break;
      }
      shell_abstract_element_t *elem = abstract_element_create(
          ab_type, tok->start, tok->length, tok->position, idx);
      if (!elem) {
        allocation_failed = true;
        break;
      }

      // Extract type-specific data
      switch (ab_type) {
      case SHELL_ABSTRACT_EV:
      case SHELL_ABSTRACT_PV:
      case SHELL_ABSTRACT_SV: {
        shell_abstract_variable_info_t variable = {0};
        if (!abstract_variable_info(tok->start, tok->length, &variable)) {
          free_abstract_element(elem);
          allocation_failed = true;
          elem = NULL;
          break;
        }
        elem->data.var.name =
            abstract_variable_name_copy(tok->start, tok->length, NULL);
        elem->data.var.is_braced = variable.is_braced;
        elem->data.var.is_quoted = tok->is_quoted;
        break;
      }

      case SHELL_ABSTRACT_AP:
      case SHELL_ABSTRACT_RP:
      case SHELL_ABSTRACT_HP:
        if (!abstract_fill_path(elem, tok->start, tok->length, false, '\0',
                                '\0'))
          elem->data.path.path = NULL;
        break;

      case SHELL_ABSTRACT_GB:
        elem->data.glob.pattern = strndup(tok->start, tok->length);
        elem->data.glob.has_slash =
            (memchr(tok->start, '/', tok->length) != NULL);
        break;

      case SHELL_ABSTRACT_CS:
      case SHELL_ABSTRACT_AR:
      case SHELL_ABSTRACT_CT:
      case SHELL_ABSTRACT_STR:
        elem->data.cmd_subst.content =
            abstract_fragment_content_copy(tok->start, tok->length, ab_type);
        break;

      default:
        break;
      }

      if (allocation_failed)
        break;

      bool detail_ok = true;
      switch (ab_type) {
      case SHELL_ABSTRACT_EV:
      case SHELL_ABSTRACT_PV:
      case SHELL_ABSTRACT_SV: {
        shell_abstract_variable_info_t variable = {0};
        detail_ok =
            elem &&
            abstract_variable_info(tok->start, tok->length, &variable) &&
            (!variable.has_static_name || elem->data.var.name != NULL);
        break;
      }
      case SHELL_ABSTRACT_AP:
      case SHELL_ABSTRACT_RP:
      case SHELL_ABSTRACT_HP:
        detail_ok = elem->data.path.path != NULL;
        break;
      case SHELL_ABSTRACT_GB:
        detail_ok = elem->data.glob.pattern != NULL;
        break;
      case SHELL_ABSTRACT_CS:
      case SHELL_ABSTRACT_AR:
      case SHELL_ABSTRACT_CT:
      case SHELL_ABSTRACT_STR:
        detail_ok = elem->data.cmd_subst.content != NULL;
        break;
      default:
        break;
      }

      if (elem->original && elem->abstraction && detail_ok &&
          shell_source_resource_error() == SHELL_OK) {
        builder.items[builder.count++] = elem;

        // Set flags
        switch (ab_type) {
        case SHELL_ABSTRACT_EV:
          abst->has_variables = true;
          break;
        case SHELL_ABSTRACT_PV:
          abst->has_pos_vars = true;
          abst->has_variables = true;
          break;
        case SHELL_ABSTRACT_SV:
          abst->has_special_vars = true;
          abst->has_variables = true;
          break;
        case SHELL_ABSTRACT_AP:
          abst->has_abs_paths = true;
          abst->has_paths = true;
          break;
        case SHELL_ABSTRACT_RP:
          abst->has_rel_paths = true;
          abst->has_paths = true;
          break;
        case SHELL_ABSTRACT_HP:
          abst->has_home_paths = true;
          abst->has_paths = true;
          break;
        case SHELL_ABSTRACT_GB:
          abst->has_globs = true;
          break;
        case SHELL_ABSTRACT_CS:
          abst->has_cmd_subst = true;
          break;
        case SHELL_ABSTRACT_AR:
          abst->has_arithmetic = true;
          break;
        case SHELL_ABSTRACT_CT:
          break;
        case SHELL_ABSTRACT_STR:
          abst->has_strings = true;
          break;
        case SHELL_ABSTRACT_REDIR:
          break;
        default:
          break;
        }
      } else {
        free_abstract_element(elem);
        allocation_failed = true;
        break;
      }
    }
    if (allocation_failed || shell_source_resource_error() != SHELL_OK)
      break;
  }

  size_t element_count = builder.count;
  if (allocation_failed || shell_source_resource_error() != SHELL_OK) {
    abst->elements = elements;
    abst->element_count = element_count;
    shell_commands_free(cmds, cmd_count);
    shell_abstract_command_free(abst);
    shell_abstract_status_t resource = abstract_resource_status();
    return resource == SHELL_ABSTRACT_OK ? builder.failure : resource;
  }

  // Set elements in result
  abst->elements = elements;
  abst->element_count = element_count;

  abstract_case_features(abst, command, parsed);
  if (shell_source_resource_error() != SHELL_OK) {
    shell_commands_free(cmds, cmd_count);
    shell_abstract_command_free(abst);
    return abstract_resource_status();
  }
  for (uint32_t i = 0; i < parsed->group_count; i++)
    abst->has_cmd_subst |= (parsed->groups[i].features &
                            (SHELL_FEAT_SUBSHELL | SHELL_FEAT_PROCESS_SUB |
                             SHELL_FEAT_SUBSHELL_FILE)) != 0;

  // Sort elements by start position
  if (element_count > 0) {
    for (size_t i = 1; i < element_count; i++) {
      shell_abstract_element_t *key = elements[i];
      size_t j = i;
      while (j > 0 && elements[j - 1]->start > key->start) {
        elements[j] = elements[j - 1];
        j--;
      }
      elements[j] = key;
    }
  }

  // Build from the owned source and the original span length. The caller's
  // raw span need not have a NUL terminator.
  shell_abstract_status_t display_status =
      build_abstracted_command(abst->original, command_length, elements,
                               element_count, &abst->display_text);
  shell_commands_free(cmds, cmd_count);

  if (display_status != SHELL_ABSTRACT_OK) {
    shell_abstract_command_free(abst);
    return display_status;
  }

  *out = abst;
  return SHELL_ABSTRACT_OK;

count_failed:
  shell_commands_free(cmds, cmd_count);
  shell_abstract_command_free(abst);
  return abstract_resource_result(count_status);
}

static shell_abstract_status_t
abstract_command_parse(const char *command, size_t command_length,
                       shell_abstract_command_t **out) {
  *out = NULL;
  shell_parse_result_t parsed;
  shell_process_status_t validation =
      shell_process_validate_supported_source(command, command_length, &parsed);
  if (validation == SHELL_PROCESS_BLANK)
    return SHELL_ABSTRACT_BLANK;
  if (validation == SHELL_PROCESS_EINPUT)
    return SHELL_ABSTRACT_EINPUT;
  if (validation == SHELL_PROCESS_ENOMEM)
    return SHELL_ABSTRACT_ENOMEM;
  if (validation == SHELL_PROCESS_EOUTPUT_LIMIT)
    return SHELL_ABSTRACT_EOVERFLOW;
  if (validation != SHELL_PROCESS_OK)
    return SHELL_ABSTRACT_EPARSE;
  return abstract_command_parse_impl(command, command_length, &parsed, out);
}

shell_abstract_status_t
shell_abstract_command_parse(const char *command, size_t command_length,
                             shell_abstract_command_t **out) {
  SHELL_SOURCE_INLINE_STORAGE(inline_storage);

  *out = NULL;
  if (!command_length || command_length > UINT32_MAX)
    return SHELL_ABSTRACT_EINPUT;
  shell_error_t begin = SHELL_SOURCE_OPERATION_BEGIN_OWNED(
      inline_storage, command, command_length);
  if (begin != SHELL_OK)
    return begin == SHELL_ENOMEM ? SHELL_ABSTRACT_ENOMEM
                                 : SHELL_ABSTRACT_EOVERFLOW;
  shell_abstract_status_t status =
      abstract_command_parse(command, command_length, out);
  status = abstract_resource_result(status);
  if (status != SHELL_ABSTRACT_OK) {
    shell_abstract_command_free(*out);
    *out = NULL;
  }
  shell_source_operation_end();
  return status;
}

/* --- QUERY FUNCTIONS --- */

const shell_abstract_element_t *const *
shell_abstract_command_get_elements(const shell_abstract_command_t *cmd,
                                    size_t *count) {
  *count = cmd->element_count;
  return (const shell_abstract_element_t *const *)cmd->elements;
}

shell_abstract_element_t *const *
shell_abstract_command_get_mutable_elements(shell_abstract_command_t *cmd,
                                            size_t *count) {
  *count = cmd->element_count;
  return cmd->elements;
}

shell_abstract_element_t *
shell_abstract_command_get_element(shell_abstract_command_t *cmd,
                                   size_t index) {
  if (index >= cmd->element_count)
    return NULL;
  return cmd->elements[index];
}

shell_abstract_element_t *
shell_abstract_command_find_element(shell_abstract_command_t *cmd,
                                    const char *abstraction) {
  for (size_t i = 0; i < cmd->element_count; i++) {
    if (cmd->elements[i]->abstraction &&
        strcmp(cmd->elements[i]->abstraction, abstraction) == 0) {
      return cmd->elements[i];
    }
  }

  return NULL;
}

/* --- RUNTIME EXPANSION --- */

static char *finish_expanded_path(char *path,
                                  const shell_runtime_context_t *ctx) {
  if (!path || !ctx->resolve_symlinks)
    return path;

  /* realpath would resolve a relative path against the analyzing process's
   * own directory, which the supplied context knows nothing about. */
  if (path[0] != '/') {
    free(path);
    return NULL;
  }
  char *resolved = realpath(path, NULL);
  free(path);
  return resolved;
}

static char *join_path(const char *base, const char *path) {
  size_t base_len = strlen(base);
  size_t path_len = strlen(path);
  bool needs_slash = base_len > 0 && base[base_len - 1] != '/';
  size_t extra = needs_slash ? 2 : 1;
  if (base_len > SIZE_MAX - path_len || base_len + path_len > SIZE_MAX - extra)
    return NULL;
  char *result = malloc(base_len + path_len + extra);
  if (!result)
    return NULL;
  memcpy(result, base, base_len);
  size_t position = base_len;
  if (needs_slash)
    result[position++] = '/';
  memcpy(result + position, path, path_len + 1);
  return result;
}

/* Tilde expansion replaces only the `~`: HOME followed by the rest of the word
 * exactly as written, so an empty HOME leaves `~/child` as the absolute
 * `/child` and a trailing slash in HOME is kept. tail is empty or begins with
 * `/`. */
static char *expand_home_prefix(const char *home, const char *tail) {
  size_t home_len = strlen(home);
  size_t tail_len = strlen(tail);
  if (home_len > SIZE_MAX - tail_len - 1)
    return NULL;
  char *result = malloc(home_len + tail_len + 1);
  if (!result)
    return NULL;
  memcpy(result, home, home_len);
  memcpy(result + home_len, tail, tail_len + 1);
  return result;
}

/* A positional or special parameter is shell state the caller may know, not an
 * environment entry. Copy the callback's value, which need not outlive it. */
static SHELL_NONNULL(1, 2) char *abstract_expand_parameter(
    const shell_abstract_element_t *elem, const shell_runtime_context_t *ctx) {
  const char *value = NULL;
  size_t length = 0;
  if (!ctx->parameters ||
      !ctx->parameters(elem->type, elem->data.var.name, ctx->parameters_context,
                       &value, &length) ||
      length == SIZE_MAX)
    return NULL;
  char *copy = malloc(length + 1);
  if (!copy)
    return NULL;
  if (length)
    memcpy(copy, value, length);
  copy[length] = '\0';
  return copy;
}

/* A path word whose active brace expansion yields several words, or none,
 * has no single static value: quote removal alone does not resolve it. The
 * element keeps its source spelling in original. */
static SHELL_NONNULL(1) bool abstract_path_is_dynamic(
    const shell_abstract_element_t *elem) {
  if (elem->data.path.in_double_quotes)
    return false;
  const char *text = elem->original;
  size_t length = strlen(text);
  char *framed = NULL;
  if (elem->data.path.open_quote || elem->data.path.close_quote) {
    if (length > SIZE_MAX - 2 || !(framed = malloc(length + 2)))
      return true;
    size_t written = 0;
    if (elem->data.path.open_quote)
      framed[written++] = elem->data.path.open_quote;
    memcpy(framed + written, text, length);
    written += length;
    if (elem->data.path.close_quote)
      framed[written++] = elem->data.path.close_quote;
    text = framed;
    length = written;
  }
  bool dynamic =
      shell_source_word_expansion_scan(text, length, SHELL_SOURCE_WORD_ARGUMENT,
                                       false, false, true)
          .dynamic;
  free(framed);
  return dynamic;
}

char *shell_abstract_element_expand(shell_abstract_element_t *elem,
                                    const shell_runtime_context_t *ctx) {
  switch (elem->type) {
  case SHELL_ABSTRACT_EV:
  case SHELL_ABSTRACT_PV:
  case SHELL_ABSTRACT_SV: {
    if (!elem->data.var.name ||
        !abstract_variable_is_plain(elem->original, strlen(elem->original)))
      return NULL;
    if (elem->type != SHELL_ABSTRACT_EV)
      return abstract_expand_parameter(elem, ctx);

    // Look up in environment
    if (ctx->env) {
      size_t varlen = strlen(elem->data.var.name);
      for (size_t i = 0; ctx->env[i]; i++) {
        if (strncmp(ctx->env[i], elem->data.var.name, varlen) == 0 &&
            ctx->env[i][varlen] == '=') {
          return strdup(ctx->env[i] + varlen + 1);
        }
      }
    }
    return NULL;
  }

  case SHELL_ABSTRACT_HP: {
    if (!elem->data.path.path || abstract_path_is_dynamic(elem))
      return NULL;
    const char *path = elem->data.path.path;

    if (path[0] == '~' && (path[1] == '/' || path[1] == '\0')) {
      const char *home = NULL;
      if (ctx->env) {
        for (size_t i = 0; ctx->env[i]; i++) {
          if (strncmp(ctx->env[i], "HOME=", 5) == 0) {
            home = ctx->env[i] + 5;
            break;
          }
        }
      }
      if (!home)
        return NULL;

      char *expanded = expand_home_prefix(home, path + 1);
      /* A nonempty relative result names a path below the context's CWD.
       * An empty result is not a pathname identifying that directory. */
      if (expanded && expanded[0] && expanded[0] != '/' && ctx->cwd) {
        char *joined = join_path(ctx->cwd, expanded);
        free(expanded);
        expanded = joined;
      }
      return finish_expanded_path(expanded, ctx);
    }
    /* `~name` names another user's home. The context carries no account
     * database, and the analyzing host need not be the executing host, so
     * the text is neither expanded nor known to be literal. */
    if (path[0] == '~')
      return NULL;
    return finish_expanded_path(strdup(path), ctx);
  }

  case SHELL_ABSTRACT_AP:
  case SHELL_ABSTRACT_RP: {
    if (!elem->data.path.path || abstract_path_is_dynamic(elem))
      return NULL;

    if (!elem->data.path.is_absolute && ctx->cwd) {
      return finish_expanded_path(join_path(ctx->cwd, elem->data.path.path),
                                  ctx);
    }
    return finish_expanded_path(strdup(elem->data.path.path), ctx);
  }

  default:
    return NULL;
  }
}

/* Variable and path elements are the only kinds with a runtime value. */
static bool abstract_element_is_expandable(shell_abstract_type_t type) {
  switch (type) {
  case SHELL_ABSTRACT_EV:
  case SHELL_ABSTRACT_PV:
  case SHELL_ABSTRACT_SV:
  case SHELL_ABSTRACT_AP:
  case SHELL_ABSTRACT_RP:
  case SHELL_ABSTRACT_HP:
    return true;
  default:
    return false;
  }
}

bool shell_abstract_command_expand(shell_abstract_command_t *cmd,
                                   const shell_runtime_context_t *ctx) {
  bool complete = true;
  for (size_t i = 0; i < cmd->element_count; i++) {
    free(cmd->elements[i]->expanded);
    cmd->elements[i]->expanded = NULL;
    if (!abstract_element_is_expandable(cmd->elements[i]->type))
      continue;

    cmd->elements[i]->expanded =
        shell_abstract_element_expand(cmd->elements[i], ctx);
    complete &= cmd->elements[i]->expanded != NULL;
  }

  return complete;
}

/* --- UTILITY FUNCTIONS --- */

shell_path_category_t shell_path_category_from_path(const char *resolved_path) {
  if (resolved_path[0] != '/') {
    return SHELL_PATH_OTHER;
  }

  /* Parent components stay at root. Stop at the first directory since
   * folding a later parent would require resolving symlinks. */
  const char *p = resolved_path;
  while (*p == '/') {
    ++p;
    if (*p == '.') {
      size_t dots = p[1] == '.' ? 2 : 1;
      if (p[dots] == '/' || !p[dots])
        p += dots;
    }
  }
  if (*p == '\0')
    return SHELL_PATH_ROOT;

  // Find first /
  const char *slash = strchr(p, '/');
  size_t first_comp_len = slash ? (size_t)(slash - p) : strlen(p);

  // Compare first component
  if (first_comp_len == 3 && strncmp(p, "etc", 3) == 0)
    return SHELL_PATH_ETC;
  if (first_comp_len == 3 && strncmp(p, "var", 3) == 0)
    return SHELL_PATH_VAR;
  if (first_comp_len == 3 && strncmp(p, "usr", 3) == 0)
    return SHELL_PATH_USR;
  if (first_comp_len == 4 && strncmp(p, "home", 4) == 0)
    return SHELL_PATH_HOME;
  if (first_comp_len == 4 && strncmp(p, "root", 4) == 0)
    return SHELL_PATH_HOME;
  if (first_comp_len == 3 && strncmp(p, "tmp", 3) == 0)
    return SHELL_PATH_TMP;
  if (first_comp_len == 4 && strncmp(p, "proc", 4) == 0)
    return SHELL_PATH_PROC;
  if (first_comp_len == 3 && strncmp(p, "sys", 3) == 0)
    return SHELL_PATH_SYS;
  if (first_comp_len == 3 && strncmp(p, "dev", 3) == 0)
    return SHELL_PATH_DEV;
  if (first_comp_len == 3 && strncmp(p, "opt", 3) == 0)
    return SHELL_PATH_OPT;
  if (first_comp_len == 3 && strncmp(p, "srv", 3) == 0)
    return SHELL_PATH_SRV;
  if (first_comp_len == 3 && strncmp(p, "run", 3) == 0)
    return SHELL_PATH_RUN;
  if (first_comp_len == 7 && strncmp(p, "sysroot", 7) == 0)
    return SHELL_PATH_SYSROOT;
  if (first_comp_len == 4 && strncmp(p, "boot", 4) == 0)
    return SHELL_PATH_BOOT;
  if (first_comp_len == 3 && strncmp(p, "mnt", 3) == 0)
    return SHELL_PATH_MNT;
  if (first_comp_len == 5 && strncmp(p, "media", 5) == 0)
    return SHELL_PATH_MEDIA;
  if (first_comp_len == 10 && strncmp(p, ".snapshots", 10) == 0)
    return SHELL_PATH_SNAPSHOT;

  return SHELL_PATH_OTHER;
}

const char *shell_abstract_type_name(shell_abstract_type_t type) {
  if (type >= 0 && type < (int)(sizeof(SHELL_ABSTRACT_TYPE_NAMES) /
                                sizeof(SHELL_ABSTRACT_TYPE_NAMES[0]))) {
    return SHELL_ABSTRACT_TYPE_NAMES[type];
  }
  return "UNKNOWN";
}

const char *shell_path_category_name(shell_path_category_t cat) {
  if (cat >= 0 && cat < (int)(sizeof(SHELL_PATH_CATEGORY_NAMES) /
                              sizeof(SHELL_PATH_CATEGORY_NAMES[0]))) {
    return SHELL_PATH_CATEGORY_NAMES[cat];
  }
  return "UNKNOWN";
}

/* --- CLEANUP --- */

void shell_abstract_command_free(shell_abstract_command_t *cmd) {
  if (!cmd)
    return;

  free((void *)cmd->original);
  free(cmd->display_text);

  if (cmd->elements) {
    for (size_t i = 0; i < cmd->element_count; i++) {
      shell_abstract_element_t *elem = cmd->elements[i];
      free_abstract_element(elem);
    }
    free(cmd->elements);
  }

  free(cmd);
}

/* --- LIGHTWEIGHT TYPE SEQUENCE GENERATION --- */

/* Whether the word is shaped like an option: a hyphen followed by at least one
 * more logical character. The logical source decides: an escaped line ending is
 * erased, so `-\<LF>` is the lone hyphen `-`. The token is a lexical word or a
 * merged word that starts at its first fragment. */
static SHELL_NONNULL(1) bool token_is_option_shaped(
    const shell_token_t *token) {
  return token->length >= 2 && token->start[0] == '-' &&
         token->type != SHELL_TOKEN_GLOB &&
         token->type != SHELL_TOKEN_EXTGLOB &&
         shell_source_logical_following(token->start, token->length, 0) <
             token->length;
}

/* Whether the word is an option: shaped like one, with no active pattern
 * syntax. A word that the lexer split into fragments, as `-$((1))*` is, still
 * holds the glob of a later fragment. */
static SHELL_NONNULL(1) bool token_is_option(const shell_token_t *token) {
  if (!token_is_option_shaped(token) ||
      shell_source_word_has_glob(token->start, token->length))
    return false;
  /* Empty quoted or process-substitution fragments need not contribute a
   * byte to argv. Keep the ordinary literal-option path allocation-free and
   * avoid an extra decode unless such fragments might be present. */
  if (token->is_quoted || memchr(token->start, '\'', token->length) ||
      memchr(token->start, '"', token->length) ||
      memchr(token->start, '<', token->length) ||
      memchr(token->start, '>', token->length)) {
    size_t decoded;
    if (shell_process_measure_word_value(token->start, token->length,
                                         &decoded) == SHELL_PROCESS_OK)
      return decoded > 1;
  }
  return true;
}

static SHELL_NONNULL(1) const
    char *token_abbreviation(const shell_lex_word_view_t *word) {
  const shell_token_t *token = &word->span;
  bool suppress_glob = shell_lex_word_suppresses_pathname(word);
  if (!suppress_glob &&
      ((word->fragment_kinds & ((UINT64_C(1) << SHELL_TOKEN_GLOB) |
                                (UINT64_C(1) << SHELL_TOKEN_EXTGLOB))) ||
       (word->after > word->first + 1 &&
        shell_source_word_has_glob(token->start, token->length))))
    return "GB";
  /* Active glob syntax takes precedence over option spelling, as in
   * shell_classify_raw_token(): only an ordinary option-shaped word is an
   * option. The value operand of an unquoted expansion is globbed where the
   * expansion stands, so `-${x:-*}` is a pattern like `-a*`. */
  if (token_is_option_shaped(token) &&
      shell_source_word_has_parameter_value_glob(token->start, token->length))
    return "GB";
  if (token_is_option(token))
    return "OPT";
  shell_abstract_type_t type;
  if (!try_abstract_type(token->type, token->start, token->length, &type))
    return "STR";
  switch (type) {
  case SHELL_ABSTRACT_EV:
    return "EV";
  case SHELL_ABSTRACT_PV:
    return "PV";
  case SHELL_ABSTRACT_SV:
    return "SV";
  case SHELL_ABSTRACT_AP:
    return "AP";
  case SHELL_ABSTRACT_RP:
    return "RP";
  case SHELL_ABSTRACT_HP:
    return "HP";
  case SHELL_ABSTRACT_GB:
    return suppress_glob ? "STR" : "GB";
  case SHELL_ABSTRACT_CS:
    return "CS";
  case SHELL_ABSTRACT_AR:
    return "AR";
  case SHELL_ABSTRACT_CT:
    return "CT";
  case SHELL_ABSTRACT_STR:
  default:
    return "STR";
  }
}

/* Expanded arguments are data. Classify their value without giving any byte
 * special meaning as a shell quote, glob, tilde or expansion operator. */
static SHELL_NONNULL(1) const
    char *stage_argument_type(const shell_lex_word_view_t *word,
                              const shell_analysis_argument_view_t *arguments) {
  const shell_dep_word_value_t *value =
      arguments ? shell_analysis_argument_lookup(arguments, word->span.start)
                : NULL;
  if (!value)
    return token_abbreviation(word);
  abstract_path_shape_t shape = {.length = value->first_length};
  if (shape.length && value->first[0] == '/')
    return "AP";
  if (shape.length > 1 && value->first[0] == '-')
    return "OPT";
  if (!shell_source_work_charge(shape.length))
    return "STR";
  const char *bytes = value->first;
  size_t length = shape.length;
  if (length && bytes[0] == '.' &&
      (length == 1 || bytes[1] == '/' ||
       (bytes[1] == '.' && (length == 2 || bytes[2] == '/'))))
    return "RP";
  return length && memchr(bytes, '/', length) ? "RP" : "STR";
}

/* Expression stages have no executable. Their anomaly signatures extend the
 * empty argv[0] sentinel with the arithmetic or conditional type symbol. */
static SHELL_NONNULL(1) size_t
    empty_stage_signature_length(const shell_command_t *stage) {
  return stage->kind != SHELL_COMMAND_SIMPLE ? 8 : 3;
}

/* Measure one typed signature and the matching raw executable record. All
 * source scanners can exhaust their operation budget, even after collection
 * has completed. Never publish results derived from a failed scan. */
static shell_process_status_t
measure_stage_signature(const shell_command_t *stage,
                        const shell_analysis_argument_view_t *arguments,
                        size_t *raw_length, size_t *inner_length) {
  shell_processed_word_iterator_t iterator;
  shell_processed_argv_iterator_init(&iterator, stage);
  shell_token_t word;
  size_t executable_length = 0;
  if (!shell_processed_word_iterator_next(&iterator, &word)) {
    *raw_length = 3;
    *inner_length = empty_stage_signature_length(stage);
  } else {
    shell_process_status_t status = shell_process_measure_word_value(
        word.start, word.length, &executable_length);
    if (status != SHELL_PROCESS_OK)
      return status;
    if (!executable_length)
      return SHELL_PROCESS_EPARSE;
    if (shell_netstring_encoded_length(executable_length, raw_length) !=
        SHELL_NETSTRING_OK)
      return SHELL_PROCESS_EOVERFLOW;
    *inner_length = *raw_length;
    shell_lex_word_view_t argument;
    while (shell_processed_word_view_next(&iterator, &argument)) {
      size_t framed = 0;
      if (shell_netstring_encoded_length(
              strlen(stage_argument_type(&argument, arguments)), &framed) !=
              SHELL_NETSTRING_OK ||
          *inner_length > SIZE_MAX - framed)
        return SHELL_PROCESS_EOVERFLOW;
      *inner_length += framed;
    }
  }
  return process_complete_status(SHELL_PROCESS_OK);
}

/* The signature's inner destination is bounded by the measured outer record.
 * The raw executable, if requested, is copied from that exact inner record.
 * This keeps the two signatures aligned and avoids a second decode of argv[0].
 */
static shell_process_status_t
write_stage_signature(const shell_command_t *stage,
                      const shell_analysis_argument_view_t *arguments,
                      char *destination, size_t capacity, size_t raw_length) {
  shell_processed_word_iterator_t iterator;
  shell_processed_argv_iterator_init(&iterator, stage);
  shell_token_t word;
  size_t written = 0;
  if (!shell_processed_word_iterator_next(&iterator, &word)) {
    if (shell_netstring_write(destination, capacity, NULL, 0, &written) !=
        SHELL_NETSTRING_OK)
      return SHELL_PROCESS_EOUTPUT_LIMIT;
    if (stage->kind != SHELL_COMMAND_SIMPLE) {
      size_t marker = 0;
      const char *type = stage->kind == SHELL_COMMAND_CONDITIONAL ? "CT" : "AR";
      if (shell_netstring_write(destination + written, capacity - written, type,
                                2, &marker) != SHELL_NETSTRING_OK)
        return SHELL_PROCESS_EOUTPUT_LIMIT;
      written += marker;
    }
  } else {
    size_t length = 0, record = 0, prefix = 0, payload = 0;
    shell_process_status_t status =
        shell_process_measure_word_value(word.start, word.length, &length);
    if (status != SHELL_PROCESS_OK)
      return status;
    if (!length ||
        shell_netstring_encoded_length(length, &record) != SHELL_NETSTRING_OK ||
        record != raw_length || record > capacity)
      return SHELL_PROCESS_EOUTPUT_LIMIT;
    (void)shell_netstring_write_prefix(destination, record, length, &prefix);
    status = shell_process_write_word_value(
        word.start, word.length, destination + prefix, length, &payload);
    if (status != SHELL_PROCESS_OK)
      return status;
    if (payload != length)
      return SHELL_PROCESS_EPARSE;
    destination[record - 1] = ',';
    written = record;
    shell_lex_word_view_t argument;
    while (shell_processed_word_view_next(&iterator, &argument)) {
      const char *abbreviation = stage_argument_type(&argument, arguments);
      size_t framed = 0;
      if (shell_netstring_write(destination + written, capacity - written,
                                abbreviation, strlen(abbreviation),
                                &framed) != SHELL_NETSTRING_OK)
        return SHELL_PROCESS_EOUTPUT_LIMIT;
      written += framed;
    }
  }
  return process_complete_status(
      written != capacity ? SHELL_PROCESS_EOUTPUT_LIMIT : SHELL_PROCESS_OK);
}

/* A NULL raw destination selects typed-only rendering. Both paths use the
 * same measured records and bounded writer, with atomic output publication. */
static shell_process_status_t
build_typed_stages(const shell_anomaly_stages_t *stages,
                   const shell_process_limits_t *limits,
                   const shell_analysis_argument_view_t *const *arguments,
                   shell_netstring_buffer_t *command,
                   shell_netstring_buffer_t *type, size_t *subcommand_count) {
  *subcommand_count = 0;
  _Static_assert(SHELL_MAX_SUBCOMMANDS <= DEP_EXECUTION_EVENT_CAPACITY &&
                     DEP_SCRIPT_UNROLL_LIMIT <= DEP_EXECUTION_EVENT_CAPACITY,
                 "stage measurements must cover both collection limits");
  size_t raw_lengths[DEP_EXECUTION_EVENT_CAPACITY];
  size_t inner_lengths[DEP_EXECUTION_EVENT_CAPACITY];
  size_t stage_count = stages->count;
  size_t raw_total = 0, typed_total = 0;
  shell_process_status_t status = process_complete_status(SHELL_PROCESS_OK);
  char *raw = NULL, *typed = NULL;
  if (status != SHELL_PROCESS_OK)
    return status;
  for (size_t c = 0; c < stage_count; ++c) {
    bool source_operation =
        shell_stage_source_operation_begin(&stages->commands[c]);
    status = measure_stage_signature(&stages->commands[c],
                                     arguments ? arguments[c] : NULL,
                                     &raw_lengths[c], &inner_lengths[c]);
    if (status != SHELL_PROCESS_OK) {
      status = shell_stage_source_operation_end(source_operation, status);
      goto fail;
    }
    status =
        shell_stage_source_operation_end(source_operation, SHELL_PROCESS_OK);
    if (status != SHELL_PROCESS_OK)
      goto fail;
    size_t framed = 0;
    if (shell_netstring_encoded_length(inner_lengths[c], &framed) !=
            SHELL_NETSTRING_OK ||
        typed_total > SIZE_MAX - framed ||
        (command && raw_total > SIZE_MAX - raw_lengths[c])) {
      status = SHELL_PROCESS_EOVERFLOW;
      goto fail;
    }
    typed_total += framed;
    if (command)
      raw_total += raw_lengths[c];
  }
  if ((limits && (raw_total > limits->max_string_bytes ||
                  raw_total > limits->max_total_bytes ||
                  typed_total > limits->max_string_bytes ||
                  typed_total > limits->max_total_bytes)) ||
      !shell_source_work_charge(raw_total) ||
      !shell_source_work_charge(typed_total)) {
    status = SHELL_PROCESS_EOUTPUT_LIMIT;
    goto fail;
  }
  status = process_complete_status(SHELL_PROCESS_OK);
  if (status != SHELL_PROCESS_OK)
    goto fail;
  size_t allocation_size = 0;
  if (command) {
    status = shell_process_cstring_allocation_size(raw_total, &allocation_size);
    if (status != SHELL_PROCESS_OK)
      goto fail;
    raw = malloc(allocation_size);
    if (!raw) {
      status = SHELL_PROCESS_ENOMEM;
      goto fail;
    }
  }
  status = shell_process_cstring_allocation_size(typed_total, &allocation_size);
  if (status != SHELL_PROCESS_OK)
    goto fail;
  typed = malloc(allocation_size);
  if (!typed) {
    status = SHELL_PROCESS_ENOMEM;
    goto fail;
  }
  size_t raw_offset = 0, typed_offset = 0;
  for (size_t c = 0; c < stage_count; ++c) {
    size_t prefix = 0, framed = 0;
    if (shell_netstring_encoded_length(inner_lengths[c], &framed) !=
            SHELL_NETSTRING_OK ||
        framed > typed_total - typed_offset ||
        raw_lengths[c] > inner_lengths[c] ||
        (command && raw_lengths[c] > raw_total - raw_offset) ||
        shell_netstring_write_prefix(
            typed + typed_offset, typed_total - typed_offset, inner_lengths[c],
            &prefix) != SHELL_NETSTRING_OK) {
      status = SHELL_PROCESS_EOUTPUT_LIMIT;
      goto fail;
    }
    char *payload = typed + typed_offset + prefix;
    bool source_operation =
        shell_stage_source_operation_begin(&stages->commands[c]);
    status = write_stage_signature(&stages->commands[c],
                                   arguments ? arguments[c] : NULL, payload,
                                   inner_lengths[c], raw_lengths[c]);
    status = shell_stage_source_operation_end(source_operation, status);
    if (status != SHELL_PROCESS_OK)
      goto fail;
    payload[inner_lengths[c]] = ',';
    typed_offset += framed;
    if (command) {
      memcpy(raw + raw_offset, payload, raw_lengths[c]);
      raw_offset += raw_lengths[c];
    }
  }
  status = process_complete_status(typed_offset != typed_total ||
                                           (command && raw_offset != raw_total)
                                       ? SHELL_PROCESS_EOUTPUT_LIMIT
                                       : SHELL_PROCESS_OK);
  if (status != SHELL_PROCESS_OK)
    goto fail;
  typed[typed_total] = '\0';
  type->data = (unsigned char *)typed;
  type->length = typed_total;
  if (command) {
    raw[raw_total] = '\0';
    command->data = (unsigned char *)raw;
    command->length = raw_total;
  }
  *subcommand_count = stage_count;
  return SHELL_PROCESS_OK;

fail:
  free(raw);
  free(typed);
  return process_complete_status(status);
}

shell_process_status_t shell_build_anomaly_netseqs_from_stages(
    const shell_anomaly_stages_t *stages, const shell_process_limits_t *limits,
    shell_netstring_buffer_t *command, shell_netstring_buffer_t *type,
    size_t *subcommand_count) {
  return build_typed_stages(stages, limits, NULL, command, type,
                            subcommand_count);
}

shell_process_status_t shell_build_anomaly_netseqs_from_ir(
    const shell_analysis_ir_t *ir, const shell_limits_t *source_limits,
    const shell_process_limits_t *limits, shell_netstring_buffer_t *command,
    shell_netstring_buffer_t *type, size_t *subcommand_count) {
  *subcommand_count = 0;
  if (ir->has_abstract_arguments) {
    if (command)
      *command = (shell_netstring_buffer_t){0};
    if (type)
      *type = (shell_netstring_buffer_t){0};
    return SHELL_PROCESS_EABSTRACT;
  }
  shell_anomaly_stages_t segments[DEP_SCRIPT_UNROLL_LIMIT] = {{0}};
  shell_command_t commands[DEP_SCRIPT_UNROLL_LIMIT];
  const shell_analysis_argument_view_t *arguments[DEP_SCRIPT_UNROLL_LIMIT];
  shell_anomaly_stages_t all = {.commands = commands};
  shell_process_status_t status = SHELL_PROCESS_OK;
  size_t collected = 0;
  while (collected < ir->count) {
    const shell_analysis_segment_t *segment = &ir->segments[collected];
    shell_anomaly_stages_t *stages = &segments[collected++];
    status = shell_anomaly_stages_collect_prevalidated(
        segment->source, segment->length, NULL, source_limits, stages);
    if (status != SHELL_PROCESS_OK)
      break;
    if (stages->count > DEP_SCRIPT_UNROLL_LIMIT - all.count) {
      status = SHELL_PROCESS_EOUTPUT_LIMIT;
      break;
    }
    for (size_t i = 0; i < stages->count; ++i) {
      commands[all.count] = stages->commands[i];
      arguments[all.count++] = &segment->arguments;
    }
  }
  if (status == SHELL_PROCESS_OK) {
    status = type ? build_typed_stages(&all, limits, arguments, command, type,
                                       subcommand_count)
                  : shell_build_command_netseq_from_stages(
                        &all, limits, command, subcommand_count);
  }
  for (size_t i = 0; i < collected; ++i)
    shell_anomaly_stages_free(&segments[i]);
  return status;
}

/* Use the same admission and lowering as Shellgate. Keep graph scratch
 * alive through rendering because the IR borrows its resolved words. */
static SHELL_NONNULL(1, 6) shell_process_status_t build_loop_anomaly_sequences(
    const char *source, size_t length, const shell_process_limits_t *limits,
    shell_netstring_buffer_t *command, shell_netstring_buffer_t *type,
    size_t *subcommand_count, bool entry_mode, size_t opening,
    const shell_dep_entry_scalar_t *entry, size_t entry_count) {
  shell_dep_limits_t graph_limits = SHELL_DEP_LIMITS_DEFAULT;
  size_t graph_size, source_size;
  if (!shell_dep_workspace_size(&graph_limits, &graph_size) ||
      !shell_source_workspace_size(length, &source_size) ||
      source_size > SIZE_MAX - graph_size)
    return SHELL_PROCESS_EOVERFLOW;
  shell_dep_graph_t graph;
  shell_analysis_ir_t ir;
  shell_dep_error_t error;
  /* The ordinary source arena hint does not include amplified loop values.
   * Grow only when the graph actually exhausts its arena. At most four
   * doublings keep allocation bounded, and every attempt shares the outer
   * source work budget. A discarded graph publishes no borrowed values. */
  for (unsigned attempt = 0;; ++attempt) {
    graph_limits.workspace_size = graph_size + source_size;
    graph_limits.workspace = malloc(graph_limits.workspace_size);
    if (!graph_limits.workspace)
      return SHELL_PROCESS_ENOMEM;
    shell_source_workspace_scope_t scope;
    shell_source_workspace_begin_retained(
        &scope, source, length,
        (unsigned char *)graph_limits.workspace + graph_size, source_size);
    error = entry_mode
                ? shell_dep_graph_parse_entry_ir(source, length, NULL,
                                                 &graph_limits, entry,
                                                 entry_count, &graph, &ir)
                : shell_dep_graph_parse_loop_ir(source, length, opening,
                                                &graph_limits, &graph, &ir);
    bool retry = error == SHELL_DEP_EWORKSPACE && attempt < 4 &&
                 source_size <= (SIZE_MAX - graph_size) / 2 &&
                 !shell_source_allocation_failed() &&
                 !shell_source_work_exhausted() &&
                 !shell_source_structural_exhausted();
    if (!retry) {
      shell_source_workspace_end(&scope);
      break;
    }
    shell_source_workspace_discard(&scope);
    free(graph_limits.workspace);
    source_size *= 2;
  }
  shell_process_status_t status;
  if (error == SHELL_DEP_OK && entry_mode && !ir.operation_count &&
      shell_source_skip_list_trivia(source, length, 0) == length)
    status = SHELL_PROCESS_BLANK;
  else if (error == SHELL_DEP_OK)
    status = shell_build_anomaly_netseqs_from_ir(&ir, NULL, limits, command,
                                                 type, subcommand_count);
  else if (error == SHELL_DEP_EUNMODELED)
    status = SHELL_PROCESS_EUNMODELED;
  else if (error == SHELL_DEP_EWORKSPACE)
    status = SHELL_PROCESS_ENOMEM;
  else if (error == SHELL_DEP_ETRUNC)
    status = SHELL_PROCESS_EOUTPUT_LIMIT;
  else if (entry_mode && error == SHELL_DEP_EINPUT)
    status = SHELL_PROCESS_EINPUT;
  else
    status = SHELL_PROCESS_EPARSE;
  free(graph_limits.workspace);
  return status;
}

static SHELL_NONNULL(1, 6) shell_process_status_t build_anomaly_sequences(
    const char *command_line, size_t command_length,
    const shell_process_limits_t *limits, shell_netstring_buffer_t *command,
    shell_netstring_buffer_t *type, size_t *subcommand_count, bool entry_mode,
    const shell_dep_entry_scalar_t *entry, size_t entry_count) {
  SHELL_SOURCE_INLINE_STORAGE(inline_storage);
  *subcommand_count = 0;
  if (!command_length || command_length > UINT32_MAX ||
      entry_count > SHELL_MAX_GROUPS || (entry != NULL) != (entry_count != 0))
    return SHELL_PROCESS_EINPUT;
  shell_error_t begin = SHELL_SOURCE_OPERATION_BEGIN_OWNED(
      inline_storage, command_line, command_length);
  if (begin != SHELL_OK)
    return shell_process_resource_status(begin);
  shell_process_status_t status;
  /* Classify invalid source bytes before selecting the graph-backed path.
   * The dependency graph intentionally coalesces byte and grammar errors. */
  shell_source_status_t bytes =
      shell_source_bytes_status(command_line, command_length);
  size_t opening = command_length;
  if (bytes == SHELL_SOURCE_COMPLETE && !entry_mode)
    opening = shell_analysis_loop_start(command_line, command_length);
  if (bytes != SHELL_SOURCE_COMPLETE) {
    status = bytes == SHELL_SOURCE_TRUNCATED ? SHELL_PROCESS_EOUTPUT_LIMIT
                                             : SHELL_PROCESS_EINPUT;
  } else if (entry_mode || opening < command_length) {
    status = build_loop_anomaly_sequences(
        command_line, command_length, limits, command, type, subcommand_count,
        entry_mode, opening, entry, entry_count);
  } else {
    shell_anomaly_stages_t stages = {0};
    status = shell_anomaly_stages_parse(command_line, command_length, limits,
                                        &stages);
    if (status == SHELL_PROCESS_OK)
      status = type ? build_typed_stages(&stages, limits, NULL, command, type,
                                         subcommand_count)
                    : shell_build_command_netseq_from_stages(
                          &stages, limits, command, subcommand_count);
    shell_anomaly_stages_free(&stages);
  }
  status = process_complete_status(status);
  if (status != SHELL_PROCESS_OK) {
    shell_netstring_buffer_free(command);
    shell_netstring_buffer_free(type);
    *subcommand_count = 0;
  }
  shell_source_operation_end();
  return status;
}

shell_process_status_t shell_build_command_netseq_buffer(
    const char *command_line, size_t command_length,
    const shell_process_limits_t *limits, shell_netstring_buffer_t *sequence,
    size_t *subcommand_count) {
  return build_anomaly_sequences(command_line, command_length, limits, sequence,
                                 NULL, subcommand_count, false, NULL, 0);
}

shell_process_status_t
shell_build_type_netseq_buffer(const char *command_line, size_t command_length,
                               const shell_process_limits_t *limits,
                               shell_netstring_buffer_t *sequence,
                               size_t *subcommand_count) {
  return build_anomaly_sequences(command_line, command_length, limits, NULL,
                                 sequence, subcommand_count, false, NULL, 0);
}

shell_process_status_t shell_build_anomaly_netseqs_buffer(
    const char *command_line, size_t command_length,
    const shell_process_limits_t *limits, shell_netstring_buffer_t *command,
    shell_netstring_buffer_t *type, size_t *subcommand_count) {
  return build_anomaly_sequences(command_line, command_length, limits, command,
                                 type, subcommand_count, false, NULL, 0);
}

shell_process_status_t shell_build_anomaly_netseqs_with_entry_scalars(
    const char *command_line, size_t command_length,
    const shell_process_limits_t *limits, const shell_dep_entry_scalar_t *entry,
    size_t entry_count, shell_netstring_buffer_t *command,
    shell_netstring_buffer_t *type, size_t *subcommand_count) {
  return build_anomaly_sequences(command_line, command_length, limits, command,
                                 type, subcommand_count, true, entry,
                                 entry_count);
}
