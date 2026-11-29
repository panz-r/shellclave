#define _XOPEN_SOURCE 700
#include "shell_abstract.h"
#include "alloc.h"
#include "shell_ascii.h"
#include "shell_conditional_internal.h"
#include "shell_netstring.h"
#include "shell_processor.h"
#include "shell_processor_internal.h"
#include "shell_sequence.h"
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
  return strchr("?#$-!@*", c) != NULL;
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

  /* `${#}` is the special parameter, while `${#name}` is the length of the
   * named parameter. */
  if (text[position] == '#') {
    size_t special_position = position;
    position = shell_source_logical_following(text, body_end, position);
    if (position == body_end) {
      out->type = SHELL_ABSTRACT_SV;
      out->name_start = special_position;
      out->name_length = 1;
      out->has_static_name = true;
      return true;
    }
    return abstract_parse_parameter_name(text, body_end, position, out,
                                         &position);
  }

  /* `${!prefix*}` and `${!prefix@}` enumerate a dynamic set. Indirection
   * otherwise still has a concrete source parameter (for example `${!name}`)
   * that is useful metadata, while `original` preserves the indirection. */
  if (text[position] == '!') {
    size_t special_position = position;
    position = shell_source_logical_following(text, body_end, position);
    if (position == body_end) {
      out->type = SHELL_ABSTRACT_SV;
      out->name_start = special_position;
      out->name_length = 1;
      out->has_static_name = true;
      return true;
    }
    size_t after = 0;
    if (!abstract_parse_parameter_name(text, body_end, position, out, &after))
      return false;
    /* The operator ends the expansion in the logical source: escaped line
     * endings before it or after it are erased. */
    size_t enumerator =
        shell_source_skip_escaped_line_endings(text, body_end, after);
    if (out->type == SHELL_ABSTRACT_EV && enumerator < body_end &&
        (text[enumerator] == '*' || text[enumerator] == '@') &&
        shell_source_logical_following(text, body_end, enumerator) ==
            body_end) {
      out->has_static_name = false;
      out->name_length = 0;
    }
    return true;
  }

  size_t after = 0;
  return abstract_parse_parameter_name(text, body_end, position, out, &after);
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
  if (logical_length == raw_length)
    return strndup(name, raw_length);
  char *copy = malloc(logical_length + 1);
  if (!copy)
    return NULL;
  size_t written = 0;
  for (size_t position = 0; position < raw_length;) {
    size_t next =
        shell_source_skip_escaped_line_endings(name, raw_length, position);
    if (next != position) {
      position = next;
      continue;
    }
    copy[written++] = name[position++];
  }
  copy[written] = '\0';
  return copy;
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
 * it holds no unescaped double quote. */
static SHELL_NONNULL(1) void abstract_visit_double_quoted(
    const char *text, size_t len, bool (*visit)(unsigned char, size_t, void *),
    void *context) {
  size_t decoded = 0;
  for (size_t position = 0; position < len;) {
    size_t next = shell_source_skip_escaped_line_endings(text, len, position);
    if (next != position) {
      position = next;
      continue;
    }
    if (text[position] == '\\' && position + 1 < len &&
        text[position + 1] != '\0' && strchr("$`\"\\", text[position + 1]))
      position++;
    visit((unsigned char)text[position++], decoded++, context);
  }
}

static SHELL_NONNULL(1) abstract_path_shape_t
    abstract_path_shape(const char *text, size_t len) {
  abstract_path_shape_t shape = {0};
  size_t decoded = 0;
  if (shell_process_visit_word_value(text, len, abstract_path_shape_byte,
                                     &shape, &decoded) == SHELL_PROCESS_OK)
    return shape;
  shape = (abstract_path_shape_t){0};
  for (size_t i = 0; i < len; i++)
    abstract_path_shape_byte((unsigned char)text[i], i, &shape);
  return shape;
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
  size_t number_end = 0;
  uint32_t descriptor = 0;
  shell_source_io_number_t number = shell_source_parse_io_number(
      token->start, 0, token->length, &number_end, &descriptor);
  if (number == SHELL_SOURCE_IO_NUMBER_OVERFLOW ||
      (number == SHELL_SOURCE_IO_NUMBER_VALID && descriptor != 1))
    return false;
  size_t first = shell_source_skip_escaped_line_endings(
      token->start, token->length,
      number == SHELL_SOURCE_IO_NUMBER_VALID ? number_end : 0);
  if (first >= token->length || token->start[first] != '>')
    return false;
  size_t second =
      shell_source_logical_following(token->start, token->length, first);
  return second < token->length && token->start[second] == '&' &&
         shell_source_logical_following(token->start, token->length, second) ==
             token->length;
}

static bool redirection_consumes_operand(const shell_token_t *token) {
  if (token->type == SHELL_TOKEN_HERESTRING ||
      token->type == SHELL_TOKEN_REDIRECT_CLOBBER ||
      token->type == SHELL_TOKEN_REDIRECT_BOTH ||
      token->type == SHELL_TOKEN_REDIRECT_BOTH_APPEND)
    return true;
  if (token->type == SHELL_TOKEN_HEREDOC || token->length == 0)
    return false;
  char last = token->start[token->length - 1];
  return last == '<' || last == '>';
}

/**
 * Classify a raw token string
 */
shell_token_type_t shell_classify_raw_token(const char *text, size_t len) {
  if (len == 0)
    return SHELL_TOKEN_END;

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
      substitution_after == len;
  bool logical_substitution =
      !logical_arithmetic &&
      shell_source_dollar_parentheses_open(text, len, 0, &open) &&
      !shell_source_dollar_arithmetic_open(text, len, 0, NULL) &&
      shell_source_find_balanced_parentheses(text, len, open,
                                             &substitution_after) &&
      substitution_after == len;

  // Arithmetic must be checked before command substitution because $((...))
  // also has the outer $(...) shape.
  if (logical_arithmetic ||
      (len >= 5 && text[0] == '$' && text[1] == '(' && text[2] == '(' &&
       text[len - 1] == ')' && text[len - 2] == ')')) {
    return SHELL_TOKEN_ARITHMETIC;
  }

  // Command substitutions can have an empty payload.
  if (logical_substitution ||
      (len >= 3 && text[0] == '$' && text[1] == '(' && text[len - 1] == ')') ||
      (len >= 2 && text[0] == '`' && text[len - 1] == '`'))
    return SHELL_TOKEN_SUBSHELL;

  // Variables
  if (text[0] == '$' && !has_glob) {
    shell_abstract_variable_info_t variable = {0};
    if (abstract_parse_variable(text, len, &variable))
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

  if (has_glob)
    return SHELL_TOKEN_GLOB;

  return SHELL_TOKEN_ARGUMENT;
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
    // Check for quoted strings first
    if ((text[0] == '"' && text[len - 1] == '"') ||
        (text[0] == '\'' && text[len - 1] == '\'')) {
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

static bool abstract_count_byte(unsigned char byte, size_t position,
                                void *context) {
  (void)byte;
  *(size_t *)context = position + 1;
  return true;
}

static bool abstract_store_byte(unsigned char byte, size_t position,
                                void *context) {
  ((char *)context)[position] = (char)byte;
  return true;
}

/* Decode a static word value into an owned string. *path stays NULL when the
 * word has no value (an unterminated quote); false reports allocation failure.
 * open_quote and close_quote, when not NUL, are the quote characters in effect
 * at the start and the end of a fragment of a longer word: the fragment is
 * decoded as it reads inside that word, so a delimiter it merely borders is
 * not published as part of its value. */
static SHELL_NONNULL(1, 5, 6) bool abstract_decode_value(
    const char *text, size_t length, char open_quote, char close_quote,
    char **path, size_t *decoded_length) {
  *path = NULL;
  *decoded_length = 0;
  char *framed = NULL;
  if (open_quote || close_quote) {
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
  bool ok = true;
  size_t measured = 0;
  if (shell_process_measure_word_value(text, length, &measured) ==
      SHELL_PROCESS_OK) {
    char *value = malloc(measured + 1);
    size_t written = 0;
    if (value && shell_process_write_word_value(text, length, value, measured,
                                                &written) == SHELL_PROCESS_OK) {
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
  if (in_double) {
    abstract_visit_double_quoted(text, length, abstract_count_byte,
                                 &decoded_length);
    path = malloc(decoded_length + 1);
    if (!path)
      return false;
    abstract_visit_double_quoted(text, length, abstract_store_byte, path);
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

  // Compute required output size, including abstracted segments and untouched
  // spans.
  size_t output_size = 1; // null terminator
  for (size_t i = 0; i < element_count; i++) {
    size_t length = strlen(elements[i]->abstraction);
    if (length > SIZE_MAX - output_size)
      return SHELL_ABSTRACT_EOVERFLOW;
    output_size += length;
  }

  // Add non-abstracted parts
  size_t last_end = 0;
  for (size_t i = 0; i < element_count; i++) {
    if (elements[i]->start > last_end) {
      size_t length = elements[i]->start - last_end;
      if (length > SIZE_MAX - output_size)
        return SHELL_ABSTRACT_EOVERFLOW;
      output_size += length;
    }
    last_end = elements[i]->end;
  }
  if (last_end < original_length) {
    size_t length = original_length - last_end;
    if (length > SIZE_MAX - output_size)
      return SHELL_ABSTRACT_EOVERFLOW;
    output_size += length;
  }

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

static bool compound_abstract_type_is_path(shell_abstract_type_t type) {
  return type == SHELL_ABSTRACT_AP || type == SHELL_ABSTRACT_RP ||
         type == SHELL_ABSTRACT_HP;
}

typedef enum {
  COMPOUND_ABSTRACT_VARIABLE = 0,
  COMPOUND_ABSTRACT_SUBSTITUTION,
  COMPOUND_ABSTRACT_STRING,
  COMPOUND_ABSTRACT_ARITHMETIC,
} compound_abstract_span_type_t;

typedef struct {
  compound_abstract_span_type_t type;
  size_t start;
  size_t after;
} compound_abstract_span_t;

/* Variables and substitutions may be nested in either direction. Emit only
 * top-level, non-overlapping spans: `${value:-$(id)}` remains one variable
 * element, while `x$VALUE$(id)` exposes both independently. ANSI-C quotes in
 * ordinary composite words retain independent string elements; arithmetic
 * expressions retain one element even when they contain nested expansions. */
typedef struct {
  const shell_token_t *token;
  size_t position;
  char quote;
} compound_abstract_span_iterator_t;

/* Required token with a valid immutable source span, retained for iteration. */
static SHELL_NONNULL(1, 2) void compound_abstract_span_iterator_init(
    compound_abstract_span_iterator_t *iterator, const shell_token_t *token) {
  *iterator = (compound_abstract_span_iterator_t){.token = token};
}

/* Iterator was initialized above; out is required writable storage. */
static SHELL_NONNULL(1, 2) bool compound_abstract_span_iterator_next(
    compound_abstract_span_iterator_t *iterator,
    compound_abstract_span_t *out) {

  const char *input = iterator->token->start;
  size_t length = iterator->token->length;
  while (iterator->position < length) {
    SHELL_SOURCE_WORD_SCAN(1);
    size_t position = iterator->position;
    char byte = input[position];
    if (iterator->quote == '\'') {
      if (byte == '\'')
        iterator->quote = 0;
      iterator->position++;
      continue;
    }
    if (byte == '\\') {
      size_t after =
          shell_source_skip_escaped_line_endings(input, length, position);
      if (after != position)
        iterator->position = after;
      else if (position + 1 < length &&
               (!iterator->quote || strchr("$`\"\\", input[position + 1])))
        iterator->position += 2;
      else
        iterator->position++;
      continue;
    }
    if ((!iterator->quote && byte == '\'') || byte == '"') {
      iterator->quote = iterator->quote ? 0 : byte;
      iterator->position++;
      continue;
    }
    size_t after = 0;
    compound_abstract_span_type_t type = COMPOUND_ABSTRACT_VARIABLE;
    if (!iterator->quote && shell_source_skip_complete_ansi_c_quote(
                                input, length, position, &after)) {
      type = COMPOUND_ABSTRACT_STRING;
    } else if (byte == '$' && shell_source_skip_variable_expansion(
                                  input, length, position, &after)) {
      /* Its nested syntax belongs to this parameter element. */
    } else {
      size_t open = 0;
      bool recognized = false;
      if (!shell_source_skip_double_quote_expansion(input, length, position,
                                                    &recognized, &after))
        return false;
      if (recognized) {
        if (byte == '$' && shell_source_dollar_arithmetic_open(
                               input, length, position, &open)) {
          type = COMPOUND_ABSTRACT_ARITHMETIC;
        } else
          type = COMPOUND_ABSTRACT_SUBSTITUTION;
      } else if (!iterator->quote && (byte == '<' || byte == '>') &&
                 shell_source_process_substitution_open(input, length, position,
                                                        &open)) {
        if (!shell_source_find_balanced_parentheses(input, length, open,
                                                    &after))
          return false;
        type = COMPOUND_ABSTRACT_SUBSTITUTION;
      } else {
        iterator->position++;
        continue;
      }
    }
    *out = (compound_abstract_span_t){type, position, after};
    iterator->position = after;
    return true;
  }
  return false;
}

/* The tokenizer supplies a live token with an immutable source span. A fully
 * quoted lone variable keeps its whole-token display abstraction; composite
 * words expose independent parameters, substitutions, arithmetic expressions,
 * and ANSI-C strings. */
static SHELL_NONNULL(1) bool token_needs_compound_abstraction(
    const shell_token_t *tok) {
  if (tok->type == SHELL_TOKEN_COMMAND || tok->type == SHELL_TOKEN_ARGUMENT) {
    compound_abstract_span_iterator_t iterator;
    compound_abstract_span_t span;
    compound_abstract_span_iterator_init(&iterator, tok);
    while (compound_abstract_span_iterator_next(&iterator, &span))
      if (span.type != COMPOUND_ABSTRACT_SUBSTITUTION)
        return true;
    return false;
  }
  if (tok->type != SHELL_TOKEN_VARIABLE_QUOTED || tok->length < 2 ||
      tok->start[0] != '"' || tok->start[tok->length - 1] != '"')
    return false;
  shell_source_variable_scan_t scan = {0};
  size_t start = 0, after = 0;
  if (!shell_source_next_variable_expansion(tok->start, tok->length, &scan,
                                            &start, &after))
    return false;
  return start != 1 || after != tok->length - 1 ||
         shell_source_next_variable_expansion(tok->start, tok->length, &scan,
                                              &start, &after);
}

/* The count pass reserves a free element slot. type is a variable or path
 * kind in [SHELL_ABSTRACT_EV, SHELL_ABSTRACT_HP], with a matching source span.
 * in_double marks a path span read inside double quotes; open_quote and
 * close_quote frame a path span as abstract_fill_path describes. */
static SHELL_NONNULL(1, 2, 3, 5, 12) bool compound_abstract_append(
    shell_abstract_command_t *command, shell_abstract_element_t **elements,
    size_t *count, shell_abstract_type_t type, const char *text, size_t length,
    size_t position, bool is_quoted, bool in_double, char open_quote,
    char close_quote, size_t indices[SHELL_ABSTRACT_HP + 1]) {
  size_t index = ++indices[type];
  shell_abstract_element_t *element = calloc(1, sizeof(*element));
  if (!element)
    return false;

  element->type = type;
  element->original = strndup(text, length);
  element->abstraction = make_abstraction(type, index);
  element->start = position;
  element->end = position + length;
  if (!element->original || !element->abstraction) {
    free_abstract_element(element);
    return false;
  }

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

  elements[(*count)++] = element;
  compound_abstract_set_flag(command, type);
  return true;
}

/* text is one validated, balanced command/process/arithmetic substitution,
 * backtick, or quoted string span. Only the opener is inspected; the caller
 * owns the matching close. Content remains raw source, excluding delimiters
 * and any physical continuations between the opener's logical punctuation. */
static SHELL_NONNULL(1) size_t
    abstract_fragment_content_start(const char *text, size_t length) {
  if (text[0] == '`' || text[0] == '\'' || text[0] == '"')
    return 1;
  size_t open = shell_source_logical_following(text, length, 0);
  if (text[0] == '(' && text[open] == '(')
    return open + 1;
  if (text[0] == '$' && text[open] == '(') {
    size_t next = shell_source_logical_following(text, length, open);
    if (next < length && text[next] == '(')
      open = next;
  }
  SHELL_SOURCE_WORD_SCAN(open);
  return open + 1;
}

/* A validated arithmetic fragment has two logical closing parentheses. Only
 * the physical continuation interval between them is visited here. */
static SHELL_NONNULL(1) size_t
    abstract_fragment_content_end(const char *text, size_t length,
                                  shell_abstract_type_t type) {
  if (type != SHELL_ABSTRACT_AR)
    return length - 1;
  size_t close =
      shell_source_skip_inline_continuations_backward(text, length - 1);
  SHELL_SOURCE_WORD_SCAN(length - close);
  return close - 1;
}

/* The balanced fragment's type is CS, AR, CT or STR. Its payload may be empty;
 * successful extraction always returns an owned string. */
static SHELL_NONNULL(1) char *abstract_fragment_content_copy(
    const char *text, size_t length, shell_abstract_type_t type) {
  if (type == SHELL_ABSTRACT_CT) {
    shell_conditional_t condition = shell_conditional_parse(text, length, 0);
    return strndup(text + condition.content, condition.end - condition.content);
  }
  size_t start = abstract_fragment_content_start(text, length);
  size_t end = abstract_fragment_content_end(text, length, type);
  return strndup(text + start, end - start);
}

/* A balanced substitution, arithmetic or ANSI-C string span from the iterator,
 * with room in elements for one entry. type is CS, AR or STR. */
static SHELL_NONNULL(1, 2, 3, 4, 8) bool compound_abstract_append_fragment(
    shell_abstract_command_t *command, shell_abstract_element_t **elements,
    size_t *count, const char *text, size_t length, size_t position,
    shell_abstract_type_t type, size_t *index) {
  shell_abstract_element_t *element = calloc(1, sizeof(*element));
  if (!element)
    return false;
  element->type = type;
  element->original = strndup(text, length);
  element->abstraction = make_abstraction(element->type, ++*index);
  element->start = position;
  element->end = position + length;
  element->data.cmd_subst.content =
      abstract_fragment_content_copy(text, length, type);
  if (!element->original || !element->abstraction ||
      !element->data.cmd_subst.content) {
    free_abstract_element(element);
    return false;
  }
  elements[(*count)++] = element;
  if (type == SHELL_ABSTRACT_STR)
    command->has_strings = true;
  else if (type == SHELL_ABSTRACT_CS)
    command->has_cmd_subst = true;
  else
    command->has_arithmetic = true;
  return true;
}

/* The operand of `${X/pattern/replacement}` after its `/` (and after the `/`,
 * `#` or `%` that selects all, prefix or suffix matches): the offset after the
 * separator that ends the pattern, or length when the replacement is absent.
 * An escaped, quoted or nested-expansion `/` belongs to the pattern. */
static SHELL_NONNULL(1) size_t
    abstract_replacement_start(const char *input, size_t length) {
  char quote = 0;
  for (size_t position = 0; position < length;) {
    size_t logical =
        shell_source_skip_escaped_line_endings(input, length, position);
    if (logical != position) {
      position = logical;
      continue;
    }
    char byte = input[position];
    if (quote == '\'') {
      quote = byte == '\'' ? 0 : quote;
      position++;
      continue;
    }
    if (byte == '\\') {
      position += position + 1 < length ? 2 : 1;
      continue;
    }
    if (byte == '\'' && !quote) {
      quote = '\'';
      position++;
      continue;
    }
    if (byte == '"') {
      quote = quote ? 0 : '"';
      position++;
      continue;
    }
    if (byte == '/' && !quote)
      return position + 1;
    bool recognized = false;
    size_t after = 0;
    if ((byte == '$' || byte == '`') &&
        shell_source_skip_double_quote_expansion(input, length, position,
                                                 &recognized, &after) &&
        recognized) {
      position = after;
      continue;
    }
    position++;
  }
  return length;
}

/* Whether an unquoted parameter expansion in the word has a default or
 * alternative operand (`${X:-*}`, `${@+a?}`) with active pathname syntax: the
 * operand is itself a word and is expanded and globbed where the expansion
 * is. The replacement of `${X/pattern/replacement}` is such a word too, while
 * its pattern is not, and the message of `${X:?word}` is a diagnostic. Pattern
 * removal (`#`, `%`), substring and case operators, name enumeration and an
 * expansion inside double quotes have other semantics and are not pathname
 * patterns. The outer word scanner treats the whole
 * expansion as opaque. The walk follows the logical source, with escaped line
 * endings removed, names the parameter by the shared recognizer, and skips
 * executable children, which are separate inspections with their own quoting.
 */
static SHELL_NONNULL(1) bool abstract_default_operand_has_glob(
    const char *input, size_t length) {
  char quote = 0;
  for (size_t position = 0; position < length;) {
    size_t logical =
        shell_source_skip_escaped_line_endings(input, length, position);
    if (logical != position) {
      position = logical;
      continue;
    }
    char byte = input[position];
    if (quote == '\'') {
      quote = byte == '\'' ? 0 : quote;
      position++;
      continue;
    }
    if (byte == '\\') {
      position += position + 1 < length ? 2 : 1;
      continue;
    }
    if (byte == '\'' && !quote) {
      quote = '\'';
      position++;
      continue;
    }
    if (byte == '"') {
      quote = quote ? 0 : '"';
      position++;
      continue;
    }
    bool recognized = false;
    size_t after = 0;
    if ((byte != '$' && byte != '`') ||
        !shell_source_skip_double_quote_expansion(input, length, position,
                                                  &recognized, &after) ||
        !recognized) {
      position++;
      continue;
    }
    size_t open = 0;
    if (!quote && byte == '$' &&
        shell_source_logical_next_is(input, length, position, '{', &open) &&
        after >= open + 2) {
      size_t cursor = open + 1;
      if (shell_source_skip_parameter_base(input, length, &cursor) ==
          SHELL_SOURCE_PARAMETER_COMPLETE) {
        cursor = shell_source_skip_escaped_line_endings(input, length, cursor);
        bool colon = cursor < after && input[cursor] == ':';
        if (colon)
          cursor =
              shell_source_skip_escaped_line_endings(input, length, cursor + 1);
        if (cursor < after && cursor + 1 < after) {
          const char *operand = input + cursor + 1;
          size_t operand_length = after - 1 - (cursor + 1);
          bool value = strchr("-=+", input[cursor]) != NULL;
          if (!value && !colon && input[cursor] == '/') {
            if (strchr("/#%", operand[0]) != NULL) {
              operand++;
              operand_length--;
            }
            size_t start = abstract_replacement_start(operand, operand_length);
            operand += start;
            operand_length -= start;
            value = true;
          }
          if (value &&
              (shell_source_word_has_glob(operand, operand_length) ||
               abstract_default_operand_has_glob(operand, operand_length)))
            return true;
        }
      }
    }
    position = after;
  }
  return false;
}

/* Features use the construct's borrowed expansion regions. Redirect operands
 * retain ordinary-word context even when their diagnostic token has a special
 * type. Each executable child remains a separate shell inspection. */
static SHELL_NONNULL(1, 2) void abstract_word_features(
    shell_abstract_command_t *command, const shell_token_t *token,
    bool redirect_operand) {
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
  if (!redirect_operand && (token->type == SHELL_TOKEN_COMMAND ||
                            token->type == SHELL_TOKEN_ARGUMENT ||
                            token->type == SHELL_TOKEN_VARIABLE ||
                            token->type == SHELL_TOKEN_VARIABLE_QUOTED))
    command->has_globs |=
        abstract_default_operand_has_glob(token->start, token->length);
  for (unsigned i = 0; i < regions.count; ++i) {
    const shell_token_region_t *region = &regions.regions[i];
    bool arithmetic = region->context == SHELL_TOKEN_REGION_ARITHMETIC;
    shell_source_substitution_scan_t scan = {
        .scope = {.arithmetic_scope = arithmetic,
                  .suppress_process = arithmetic}};
    command->has_arithmetic |= arithmetic;
    size_t start, after;
    shell_source_substitution_kind_t kind;
    while (shell_source_next_executable_substitution(
               region->text, region->length, &scan, &start, &after, &kind) ==
           SHELL_SOURCE_SCAN_FOUND)
      command->has_cmd_subst = true;
    if (!redirect_operand) {
      command->has_variables |= scan.has_variables;
      command->has_pos_vars |= scan.has_positional;
      command->has_special_vars |= scan.has_special;
      command->has_arithmetic |= scan.has_arithmetic;
    }
  }
}

/* Literal regions of a whole double-quoted word exclude its outer quote
 * delimiters. Keep this contraction shared by sizing and emission so quotes
 * stay in diagnostic source rather than in path metadata. The iterator
 * supplies 0 <= start <= end <= token->length, including empty regions. */
static SHELL_NONNULL(1, 2, 3) void compound_abstract_literal_bounds(
    const shell_token_t *token, size_t *start, size_t *end) {
  if (token->type != SHELL_TOKEN_VARIABLE_QUOTED)
    return;
  if (*start < *end && *start == 0)
    (*start)++;
  if (*start < *end && *end == token->length)
    (*end)--;
}

/* A literal span is read inside double quotes when the quote state at its
 * neighboring expansion is `"` and the span itself holds no quote character,
 * which would change that state. Quoting is lexical context: the span's bytes
 * alone do not say whether `~` expands or `\q` loses its backslash. The span
 * lies within the token, as the iterator supplies it. */
static SHELL_NONNULL(1) bool compound_abstract_literal_in_double(
    const shell_token_t *token, size_t start, size_t end, char quote) {
  return quote == '"' && !memchr(token->start + start, '"', end - start);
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
static SHELL_NONNULL(1, 6) bool compound_abstract_literal_view(
    const shell_token_t *token, size_t start, size_t end, char begin_quote,
    char end_quote, compound_abstract_literal_t *literal) {
  size_t word_offset = start;
  /* Double quotes govern a span through its neighboring expansion: the next
   * one, or for the last span the one before it. */
  char neighbor_quote = end == token->length ? begin_quote : end_quote;
  compound_abstract_literal_bounds(token, &start, &end);
  if (start == end)
    return false;
  *literal = (compound_abstract_literal_t){.start = start, .end = end};
  literal->in_double =
      compound_abstract_literal_in_double(token, start, end, neighbor_quote);
  if (literal->in_double)
    return abstract_double_quoted_path_type(token->start + start, end - start,
                                            &literal->type);
  literal->open_quote = begin_quote;
  literal->close_quote = end_quote;
  if (literal->open_quote && token->start[start] == literal->open_quote) {
    literal->start++;
    literal->open_quote = '\0';
  }
  if (literal->close_quote && literal->start < end &&
      token->start[end - 1] == literal->close_quote &&
      (literal->close_quote != '"' ||
       !abstract_delimiter_is_escaped(token->start, literal->start, end - 1))) {
    literal->end--;
    literal->close_quote = '\0';
  }
  if (literal->start == literal->end ||
      !try_abstract_type(SHELL_TOKEN_ARGUMENT, token->start + literal->start,
                         literal->end - literal->start, &literal->type) ||
      !compound_abstract_type_is_path(literal->type))
    return false;
  if (literal->type == SHELL_ABSTRACT_HP && word_offset != 0)
    literal->type = SHELL_ABSTRACT_RP;
  return true;
}

/* Emit the path element of a literal span of a composite word, if it has one.
 * start <= end <= token->length; begin_quote and end_quote are the quote
 * states at the span's ends. The count pass reserves any entry. */
static SHELL_NONNULL(1, 2, 3, 4, 9) bool compound_abstract_append_literal(
    shell_abstract_command_t *command, shell_abstract_element_t **elements,
    size_t *count, const shell_token_t *token, size_t start, size_t end,
    char begin_quote, char end_quote, size_t indices[SHELL_ABSTRACT_HP + 1]) {
  compound_abstract_literal_t literal;
  return !compound_abstract_literal_view(token, start, end, begin_quote,
                                         end_quote, &literal) ||
         compound_abstract_append(
             command, elements, count, literal.type,
             token->start + literal.start, literal.end - literal.start,
             token->position + literal.start, token->is_quoted,
             literal.in_double, literal.open_quote, literal.close_quote,
             indices);
}

/* start <= end <= token->length and the quotes, as supplied by the span
 * iterator. */
static SHELL_NONNULL(1, 6) bool compound_abstract_count_literal(
    const shell_token_t *token, size_t start, size_t end, char begin_quote,
    char end_quote, size_t *count) {
  compound_abstract_literal_t literal;
  if (!compound_abstract_literal_view(token, start, end, begin_quote, end_quote,
                                      &literal))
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
static SHELL_NONNULL(1, 2) bool compound_abstract_element_count(
    const shell_token_t *token, size_t *count) {

  size_t total = 0;
  size_t literal_start = 0;
  bool found_span = false;
  char quote = 0, literal_quote = 0;
  compound_abstract_span_iterator_t iterator;
  compound_abstract_span_iterator_init(&iterator, token);
  compound_abstract_span_t span;
  while (compound_abstract_span_iterator_next(&iterator, &span)) {
    quote = iterator.quote;
    if (!compound_abstract_count_literal(token, literal_start, span.start,
                                         literal_quote, quote, &total))
      return false;
    if (total == SIZE_MAX)
      return false;
    total++;
    found_span = true;
    literal_start = span.after;
    literal_quote = quote;
  }
  if (found_span &&
      !compound_abstract_count_literal(token, literal_start, token->length,
                                       literal_quote, iterator.quote, &total))
    return false;
  *count = total;
  return true;
}

/* Whether the token type is a fragment that can be followed by more bytes of
 * the same shell word. */
static bool abstract_token_is_word_fragment(shell_token_type_t type) {
  switch (type) {
  case SHELL_TOKEN_COMMAND:
  case SHELL_TOKEN_ARGUMENT:
  case SHELL_TOKEN_VARIABLE:
  case SHELL_TOKEN_VARIABLE_QUOTED:
  case SHELL_TOKEN_SPECIAL_VAR:
  case SHELL_TOKEN_GLOB:
  case SHELL_TOKEN_SUBSHELL:
  case SHELL_TOKEN_ARITHMETIC:
  case SHELL_TOKEN_PROCESS_SUB:
  case SHELL_TOKEN_ANSI_C_QUOTED:
  case SHELL_TOKEN_EXTGLOB:
    return true;
  default:
    return false;
  }
}

/* Whether token continues the shell word that previous ends, with only escaped
 * line endings between them: the lexer exposes the fragments of one word as
 * tokens, and a tilde after such a fragment is literal. Both tokens are spans
 * of source, which has length bytes. */
static SHELL_NONNULL(1, 3, 4) bool abstract_token_continues_word(
    const char *source, size_t length, const shell_token_t *previous,
    const shell_token_t *token) {
  return abstract_token_is_word_fragment(previous->type) &&
         shell_source_skip_escaped_line_endings(
             source, length, previous->position + previous->length) ==
             token->position;
}

/* --- MAIN ABSTRACTION FUNCTION --- */

static shell_abstract_status_t
abstract_command_parse_impl(const char *command, size_t command_length,
                            shell_abstract_command_t **out) {
  *out = NULL;

  /* The public adapter validated this immutable source list. Construct its
   * borrowed lexical view without repeating recursive grammar validation. */
  shell_command_t *cmds = NULL;
  size_t cmd_count = 0;

  switch (shell_tokenize_prevalidated_commands(command, command_length, true,
                                               &cmds, &cmd_count)) {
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

  if (cmd_count == 0 || cmds[0].token_count == 0) {
    shell_commands_free(cmds, cmd_count);
    return SHELL_ABSTRACT_EPARSE;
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
  for (size_t c = 0; c < cmd_count; c++) {
    if (cmds[c].token_count > SIZE_MAX - max_elements) {
      shell_commands_free(cmds, cmd_count);
      free((void *)abst->original);
      free(abst);
      return SHELL_ABSTRACT_EOVERFLOW;
    }
    max_elements += cmds[c].token_count;
    /* An expandable heredoc body is not a token of its command; the
     * tokenizer reports its executable substitutions. */
    abst->has_cmd_subst |= cmds[c].has_subshells;
    for (size_t i = 0; i < cmds[c].token_count; i++) {
      const shell_token_t *token = &cmds[c].tokens[i];
      /* Use the emission predicate, including multi-expansion quoted words.
       * Filtering only COMMAND/ARGUMENT undercounts VARIABLE_QUOTED tokens. */
      if (!token_needs_compound_abstraction(token))
        continue;
      size_t compound_elements = 0;
      if (!compound_abstract_element_count(token, &compound_elements) ||
          compound_elements == 0 ||
          compound_elements - 1 > SIZE_MAX - max_elements) {
        shell_commands_free(cmds, cmd_count);
        free((void *)abst->original);
        free(abst);
        return SHELL_ABSTRACT_EOVERFLOW;
      }
      /* `max_elements` already includes this lexical token. Replace that one
       * slot with the exact number of sub-elements that emission will append.
       */
      max_elements += compound_elements - 1;
    }
  }
  if (max_elements > SIZE_MAX / sizeof(shell_abstract_element_t *)) {
    shell_commands_free(cmds, cmd_count);
    free((void *)abst->original);
    free(abst);
    return SHELL_ABSTRACT_EOVERFLOW;
  }
  shell_abstract_element_t **elements =
      calloc(max_elements, sizeof(shell_abstract_element_t *));

  if (!elements) {
    shell_commands_free(cmds, cmd_count);
    free((void *)abst->original);
    free(abst);
    return SHELL_ABSTRACT_ENOMEM;
  }

  // Indices for each abstract type
  size_t idx_ct = 0;
  size_t idx_ev = 0, idx_pv = 0, idx_sv = 0;
  size_t idx_ap = 0, idx_rp = 0, idx_hp = 0;
  size_t idx_gb = 0, idx_cs = 0, idx_ar = 0, idx_str = 0, idx_rd = 0;
  size_t compound_indices[SHELL_ABSTRACT_HP + 1] = {0};

  size_t element_count = 0;
  bool allocation_failed = false;

  // Process every command stage. Token positions remain absolute offsets into
  // the original expression, so one sorted element list can represent the
  // complete pipeline or conditional sequence.
  for (size_t c = 0; c < cmd_count; c++) {
    shell_command_t *cmd = &cmds[c];
    bool redirect_operand = false;
    bool legacy_output_operand = false;
    for (size_t i = 0; i < cmd->token_count; i++) {
      shell_token_t *tok = &cmd->tokens[i];
      shell_token_t redirect_word;

      if (shell_token_type_is_redirection(tok->type)) {
        abst->has_redirects = true;
        redirect_operand = redirection_consumes_operand(tok);
        legacy_output_operand = redirection_is_legacy_output(tok);
        continue;
      }

      if (legacy_output_operand) {
        /* A static pathname after `>&` is a redirection target; descriptors
         * and unresolved words keep their ordinary classification. */
        legacy_output_operand = false;
        size_t operand_after = 0;
        if (shell_source_skip_shell_word(command, command_length, tok->position,
                                         &operand_after) &&
            shell_process_classify_legacy_output_target(
                command + tok->position, operand_after - tok->position) ==
                SHELL_PROCESS_LEGACY_REDIRECT_PATH)
          redirect_operand = true;
      }

      if (redirect_operand) {
        /* The diagnostic lexer can expose arithmetic/substitution fragments
         * separately. A redirect consumes their complete shell word, not just
         * its first fragment. Find that boundary once and consume the fragments
         * in order; this is semantic ownership, not parse-result verification.
         * The prevalidated source is complete, so its word always ends,
         * including at a final lone backslash.
         */
        size_t after = 0;
        (void)shell_source_skip_complete_shell_word(command, command_length,
                                                    tok->position, &after);
        redirect_word = *tok;
        redirect_word.length = after - tok->position;
        tok = &redirect_word;
        while (i + 1 < cmd->token_count && cmd->tokens[i + 1].position < after)
          i++;
      }

      /* A simple word may combine a literal path prefix with one or more
       * parameters. Extract those spans independently without turning the
       * containing argv word into separate shell tokens. */
      if (!redirect_operand && token_needs_compound_abstraction(tok)) {
        abstract_word_features(abst, tok, false);
        compound_indices[SHELL_ABSTRACT_EV] = idx_ev;
        compound_indices[SHELL_ABSTRACT_PV] = idx_pv;
        compound_indices[SHELL_ABSTRACT_SV] = idx_sv;
        compound_indices[SHELL_ABSTRACT_AP] = idx_ap;
        compound_indices[SHELL_ABSTRACT_RP] = idx_rp;
        compound_indices[SHELL_ABSTRACT_HP] = idx_hp;
        bool compound = false;
        size_t literal_start = 0;
        char quote = 0, literal_quote = 0;
        compound_abstract_span_iterator_t iterator;
        compound_abstract_span_iterator_init(&iterator, tok);
        compound_abstract_span_t span;
        while (compound_abstract_span_iterator_next(&iterator, &span)) {
          quote = iterator.quote;
          if (!compound_abstract_append_literal(
                  abst, elements, &element_count, tok, literal_start,
                  span.start, literal_quote, quote, compound_indices)) {
            allocation_failed = true;
            break;
          }

          if (span.type == COMPOUND_ABSTRACT_VARIABLE) {
            shell_abstract_variable_info_t variable = {0};
            if (!abstract_variable_info(tok->start + span.start,
                                        span.after - span.start, &variable) ||
                !compound_abstract_append(
                    abst, elements, &element_count, variable.type,
                    tok->start + span.start, span.after - span.start,
                    tok->position + span.start, quote == '"', false, '\0', '\0',
                    compound_indices)) {
              allocation_failed = true;
              break;
            }
          } else if (!compound_abstract_append_fragment(
                         abst, elements, &element_count,
                         tok->start + span.start, span.after - span.start,
                         tok->position + span.start,
                         span.type == COMPOUND_ABSTRACT_STRING
                             ? SHELL_ABSTRACT_STR
                         : span.type == COMPOUND_ABSTRACT_ARITHMETIC
                             ? SHELL_ABSTRACT_AR
                             : SHELL_ABSTRACT_CS,
                         span.type == COMPOUND_ABSTRACT_STRING ? &idx_str
                         : span.type == COMPOUND_ABSTRACT_ARITHMETIC
                             ? &idx_ar
                             : &idx_cs)) {
            allocation_failed = true;
            break;
          }
          compound = true;
          literal_start = span.after;
          literal_quote = quote;
        }
        if (compound && !allocation_failed &&
            !compound_abstract_append_literal(
                abst, elements, &element_count, tok, literal_start, tok->length,
                literal_quote, iterator.quote, compound_indices))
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
      if (abstractable)
        abstract_word_features(abst, tok, redirect_operand);
      redirect_operand = false;

      if (!abstractable)
        continue; // Not abstractable

      /* A tilde expands only at the start of a word. */
      if (ab_type == SHELL_ABSTRACT_HP && i > 0 &&
          abstract_token_continues_word(command, command_length,
                                        &cmd->tokens[i - 1], tok))
        ab_type = SHELL_ABSTRACT_RP;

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

      // Create abstract element
      shell_abstract_element_t *elem =
          calloc(1, sizeof(shell_abstract_element_t));
      if (!elem) {
        allocation_failed = true;
        break;
      }

      elem->type = ab_type;
      // Make a copy of the original token text (null-terminated)
      elem->original = strndup(tok->start, tok->length);
      elem->start = tok->position;
      elem->end = tok->position + tok->length;
      elem->abstraction = make_abstraction(ab_type, idx);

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

      if (elem->original && elem->abstraction && detail_ok) {
        elements[element_count++] = elem;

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
    if (allocation_failed)
      break;
  }

  if (allocation_failed) {
    abst->elements = elements;
    abst->element_count = element_count;
    shell_commands_free(cmds, cmd_count);
    shell_abstract_command_free(abst);
    return SHELL_ABSTRACT_ENOMEM;
  }

  // Set elements in result
  abst->elements = elements;
  abst->element_count = element_count;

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
}

static shell_abstract_status_t
abstract_command_parse(const char *command, size_t command_length,
                       shell_abstract_command_t **out) {
  *out = NULL;
  shell_process_status_t validation =
      shell_process_validate_supported_source(command, command_length, NULL);
  if (validation == SHELL_PROCESS_BLANK)
    return SHELL_ABSTRACT_BLANK;
  if (validation == SHELL_PROCESS_EINPUT)
    return SHELL_ABSTRACT_EINPUT;
  if (validation == SHELL_PROCESS_EOUTPUT_LIMIT)
    return SHELL_ABSTRACT_EOVERFLOW;
  if (validation != SHELL_PROCESS_OK)
    return SHELL_ABSTRACT_EPARSE;
  return abstract_command_parse_impl(command, command_length, out);
}

shell_abstract_status_t
shell_abstract_command_parse(const char *command, size_t command_length,
                             shell_abstract_command_t **out) {
  *out = NULL;
  if (!shell_source_operation_begin_owned(command, command_length))
    return SHELL_ABSTRACT_ENOMEM;
  shell_abstract_status_t status =
      abstract_command_parse(command, command_length, out);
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
                       &value, &length))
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
  return !elem->data.path.in_double_quotes &&
         shell_source_word_expansion(elem->original, strlen(elem->original),
                                     SHELL_SOURCE_WORD_ARGUMENT)
             .dynamic;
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
      /* A relative HOME names a directory below the context's CWD. */
      if (expanded && expanded[0] != '/' && ctx->cwd) {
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

  /* Redundant leading separators name the same location. */
  const char *p = resolved_path;
  while (*p == '/')
    p++;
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

/* Whether the word is an option: a hyphen followed by at least one more
 * logical character, with no active pattern syntax. The logical source decides
 * both conditions. An escaped line ending is erased, so `-\<LF>` is the lone
 * hyphen `-`, and a word that the lexer split into fragments, as `-$((1))*`
 * is, still holds the glob of a later fragment. The token is a lexical word or
 * a merged word that starts at its first fragment. */
static SHELL_NONNULL(1) bool token_is_option(const shell_token_t *token) {
  return token->length >= 2 && token->start[0] == '-' &&
         token->type != SHELL_TOKEN_GLOB &&
         token->type != SHELL_TOKEN_EXTGLOB &&
         shell_source_logical_following(token->start, token->length, 0) <
             token->length &&
         !shell_source_word_has_glob(token->start, token->length);
}

static const char *token_abbreviation(const shell_token_t *token) {
  /* Active glob syntax takes precedence over option spelling, as in
   * shell_classify_raw_token(): only an ordinary option-shaped word is an
   * option. */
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
    return "GB";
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

/* Expression stages have no executable. Their anomaly signatures extend the
 * empty argv[0] sentinel with the arithmetic or conditional type symbol. */
static SHELL_NONNULL(1) size_t
    empty_stage_signature_length(const shell_command_t *stage) {
  return stage->kind != SHELL_COMMAND_SIMPLE ? 8 : 3;
}

static shell_process_status_t
shell_build_type_netseq_impl(const char *command, size_t command_length,
                             const shell_process_limits_t *limits,
                             char **netseq, size_t *netseq_length,
                             size_t *subcommand_count) {
  *netseq = NULL;
  if (netseq_length)
    *netseq_length = 0;
  *subcommand_count = 0;

  shell_anomaly_stages_t stages = {0};
  shell_process_status_t status =
      shell_anomaly_stages_parse(command, command_length, limits, &stages);
  if (status != SHELL_PROCESS_OK)
    return status;

  size_t outer_length = 0;
  size_t rendered_count = 0;
  for (size_t c = 0; c < stages.count; c++) {
    shell_processed_word_iterator_t iterator;
    shell_processed_argv_iterator_init(&iterator, &stages.commands[c]);
    shell_token_t word;
    if (!shell_processed_word_iterator_next(&iterator, &word)) {
      /* A redirect-only simple command has no executable. Preserve it as an
       * anomaly-only netargv whose argv[0] is the canonical empty word. */
      size_t inner_length = empty_stage_signature_length(&stages.commands[c]);
      size_t framed = 0;
      if (shell_netstring_encoded_length(inner_length, &framed) !=
              SHELL_NETSTRING_OK ||
          outer_length > SIZE_MAX - framed) {
        status = SHELL_PROCESS_EOVERFLOW;
        goto fail_type_netseq;
      }
      outer_length += framed;
      rendered_count++;
      continue;
    }
    size_t inner_length = 0;
    size_t decoded_length = 0;
    status = shell_process_measure_word_value(word.start, word.length,
                                              &decoded_length);
    if (status != SHELL_PROCESS_OK)
      goto fail_type_netseq;
    if (decoded_length == 0) {
      status = SHELL_PROCESS_EPARSE;
      goto fail_type_netseq;
    }
    if (shell_netstring_encoded_length(decoded_length, &inner_length) !=
        SHELL_NETSTRING_OK) {
      status = SHELL_PROCESS_EOVERFLOW;
      goto fail_type_netseq;
    }
    while (shell_processed_word_iterator_next(&iterator, &word)) {
      const char *abbreviation = token_abbreviation(&word);
      size_t length = strlen(abbreviation);
      size_t framed = 0;
      if (shell_netstring_encoded_length(length, &framed) !=
              SHELL_NETSTRING_OK ||
          inner_length > SIZE_MAX - framed) {
        status = SHELL_PROCESS_EOVERFLOW;
        goto fail_type_netseq;
      }
      inner_length += framed;
    }
    size_t framed = 0;
    if (shell_netstring_encoded_length(inner_length, &framed) !=
        SHELL_NETSTRING_OK) {
      status = SHELL_PROCESS_EOVERFLOW;
      goto fail_type_netseq;
    }
    if (outer_length > SIZE_MAX - framed) {
      status = SHELL_PROCESS_EOVERFLOW;
      goto fail_type_netseq;
    }
    outer_length += framed;
    rendered_count++;
  }
  if (limits && (outer_length > limits->max_string_bytes ||
                 outer_length > limits->max_total_bytes)) {
    status = SHELL_PROCESS_EOUTPUT_LIMIT;
    goto fail_type_netseq;
  }
  size_t outer_allocation_size = 0;
  status = shell_process_cstring_allocation_size(outer_length,
                                                 &outer_allocation_size);
  if (status != SHELL_PROCESS_OK)
    goto fail_type_netseq;
  char *outer = malloc(outer_allocation_size);
  if (!outer) {
    status = SHELL_PROCESS_ENOMEM;
    goto fail_type_netseq;
  }
  char *position = outer;
  for (size_t c = 0; c < stages.count; c++) {
    shell_processed_word_iterator_t iterator;
    shell_processed_argv_iterator_init(&iterator, &stages.commands[c]);
    shell_token_t word;
    if (!shell_processed_word_iterator_next(&iterator, &word)) {
      size_t inner_length = empty_stage_signature_length(&stages.commands[c]);
      size_t outer_prefix = 0;
      size_t argv0_prefix = 0;
      (void)shell_netstring_write_prefix(position, SIZE_MAX, inner_length,
                                         &outer_prefix);
      position += outer_prefix;
      (void)shell_netstring_write_prefix(position, SIZE_MAX, 0, &argv0_prefix);
      position += argv0_prefix;
      *position++ = ',';
      if (stages.commands[c].kind != SHELL_COMMAND_SIMPLE) {
        memcpy(position,
               stages.commands[c].kind == SHELL_COMMAND_CONDITIONAL ? "2:CT,"
                                                                    : "2:AR,",
               5);
        position += 5;
      }
      *position++ = ',';
      continue;
    }
    size_t inner_length = 0;
    size_t decoded_length = 0;
    (void)shell_process_measure_word_value(word.start, word.length,
                                           &decoded_length);
    (void)shell_netstring_encoded_length(decoded_length, &inner_length);
    shell_processed_word_iterator_t sizing = iterator;
    shell_token_t argument;
    while (shell_processed_word_iterator_next(&sizing, &argument)) {
      size_t length = strlen(token_abbreviation(&argument));
      size_t framed = 0;
      (void)shell_netstring_encoded_length(length, &framed);
      inner_length += framed;
    }
    size_t outer_prefix = 0, executable_prefix = 0;
    (void)shell_netstring_write_prefix(position, SIZE_MAX, inner_length,
                                       &outer_prefix);
    position += outer_prefix;
    (void)shell_netstring_write_prefix(position, SIZE_MAX, decoded_length,
                                       &executable_prefix);
    position += executable_prefix;
    size_t written = 0;
    (void)shell_process_write_word_value(word.start, word.length, position,
                                         decoded_length, &written);
    position += written;
    *position++ = ',';
    while (shell_processed_word_iterator_next(&iterator, &argument)) {
      const char *abbreviation = token_abbreviation(&argument);
      size_t length = strlen(abbreviation);
      size_t prefix = 0;
      (void)shell_netstring_write_prefix(position, SIZE_MAX, length, &prefix);
      position += prefix;
      memcpy(position, abbreviation, length);
      position += length;
      *position++ = ',';
    }
    *position++ = ',';
  }
  *position = '\0';
  shell_anomaly_stages_free(&stages);
  *netseq = outer;
  if (netseq_length)
    *netseq_length = outer_length;
  *subcommand_count = rendered_count;
  return SHELL_PROCESS_OK;

fail_type_netseq:
  shell_anomaly_stages_free(&stages);
  return status;
}

shell_process_status_t
shell_build_type_netseq_buffer(const char *command, size_t command_length,
                               const shell_process_limits_t *limits,
                               shell_netstring_buffer_t *sequence,
                               size_t *subcommand_count) {
  char *encoded = NULL;
  size_t length = 0;
  *subcommand_count = 0;
  if (!shell_source_operation_begin_owned(command, command_length))
    return SHELL_PROCESS_ENOMEM;
  shell_process_status_t status = shell_build_type_netseq_impl(
      command, command_length, limits, &encoded, &length, subcommand_count);
  shell_source_operation_end();
  if (status != SHELL_PROCESS_OK)
    return status;
  sequence->data = (unsigned char *)encoded;
  sequence->length = length;
  return SHELL_PROCESS_OK;
}

shell_process_status_t shell_build_anomaly_netseqs_from_stages(
    const shell_anomaly_stages_t *stages, const shell_process_limits_t *limits,
    shell_netstring_buffer_t *command, shell_netstring_buffer_t *type,
    size_t *subcommand_count) {
  *subcommand_count = 0;
  shell_process_status_t status = SHELL_PROCESS_OK;

  size_t command_total = 0;
  size_t type_total = 0;
  size_t rendered_count = 0;
  for (size_t c = 0; c < stages->count; c++) {
    shell_processed_word_iterator_t iterator;
    shell_processed_argv_iterator_init(&iterator, &stages->commands[c]);
    shell_token_t word;
    if (!shell_processed_word_iterator_next(&iterator, &word)) {
      size_t raw_record_length = 0;
      size_t type_inner_length =
          empty_stage_signature_length(&stages->commands[c]);
      size_t type_record_length = 0;
      if (shell_netstring_encoded_length(0, &raw_record_length) !=
              SHELL_NETSTRING_OK ||
          command_total > SIZE_MAX - raw_record_length ||
          shell_netstring_encoded_length(
              type_inner_length, &type_record_length) != SHELL_NETSTRING_OK ||
          type_total > SIZE_MAX - type_record_length) {
        status = SHELL_PROCESS_EOVERFLOW;
        goto fail;
      }
      command_total += raw_record_length;
      type_total += type_record_length;
      rendered_count++;
      continue;
    }
    size_t executable_length = 0;
    status = shell_process_measure_word_value(word.start, word.length,
                                              &executable_length);
    if (status != SHELL_PROCESS_OK || executable_length == 0) {
      if (status == SHELL_PROCESS_OK)
        status = SHELL_PROCESS_EPARSE;
      goto fail;
    }
    size_t raw_record_length = 0;
    if (shell_netstring_encoded_length(executable_length, &raw_record_length) !=
            SHELL_NETSTRING_OK ||
        command_total > SIZE_MAX - raw_record_length) {
      status = SHELL_PROCESS_EOVERFLOW;
      goto fail;
    }
    command_total += raw_record_length;

    size_t type_inner_length = raw_record_length;
    while (shell_processed_word_iterator_next(&iterator, &word)) {
      size_t abbreviation_length = strlen(token_abbreviation(&word));
      size_t record_length = 0;
      if (shell_netstring_encoded_length(abbreviation_length, &record_length) !=
              SHELL_NETSTRING_OK ||
          type_inner_length > SIZE_MAX - record_length) {
        status = SHELL_PROCESS_EOVERFLOW;
        goto fail;
      }
      type_inner_length += record_length;
    }
    size_t type_record_length = 0;
    if (shell_netstring_encoded_length(
            type_inner_length, &type_record_length) != SHELL_NETSTRING_OK ||
        type_total > SIZE_MAX - type_record_length) {
      status = SHELL_PROCESS_EOVERFLOW;
      goto fail;
    }
    type_total += type_record_length;
    rendered_count++;
  }
  if (limits && (command_total > limits->max_string_bytes ||
                 command_total > limits->max_total_bytes ||
                 type_total > limits->max_string_bytes ||
                 type_total > limits->max_total_bytes)) {
    status = SHELL_PROCESS_EOUTPUT_LIMIT;
    goto fail;
  }

  size_t raw_allocation_size = 0;
  size_t typed_allocation_size = 0;
  status = shell_process_cstring_allocation_size(command_total,
                                                 &raw_allocation_size);
  if (status != SHELL_PROCESS_OK)
    goto fail;
  status =
      shell_process_cstring_allocation_size(type_total, &typed_allocation_size);
  if (status != SHELL_PROCESS_OK)
    goto fail;
  char *raw = malloc(raw_allocation_size);
  char *typed = malloc(typed_allocation_size);
  if (!raw || !typed) {
    free(raw);
    free(typed);
    status = SHELL_PROCESS_ENOMEM;
    goto fail;
  }

  char *raw_position = raw;
  char *type_position = typed;
  for (size_t c = 0; c < stages->count; c++) {
    shell_processed_word_iterator_t iterator;
    shell_processed_argv_iterator_init(&iterator, &stages->commands[c]);
    shell_token_t word;
    if (!shell_processed_word_iterator_next(&iterator, &word)) {
      size_t prefix_length = 0;
      (void)shell_netstring_write_prefix(raw_position, SIZE_MAX, 0,
                                         &prefix_length);
      raw_position += prefix_length;
      *raw_position++ = ',';

      size_t type_inner_length =
          empty_stage_signature_length(&stages->commands[c]);
      (void)shell_netstring_write_prefix(type_position, SIZE_MAX,
                                         type_inner_length, &prefix_length);
      type_position += prefix_length;
      (void)shell_netstring_write_prefix(type_position, SIZE_MAX, 0,
                                         &prefix_length);
      type_position += prefix_length;
      *type_position++ = ',';
      if (stages->commands[c].kind != SHELL_COMMAND_SIMPLE) {
        memcpy(type_position,
               stages->commands[c].kind == SHELL_COMMAND_CONDITIONAL ? "2:CT,"
                                                                     : "2:AR,",
               5);
        type_position += 5;
      }
      *type_position++ = ',';
      continue;
    }
    size_t executable_length = 0;
    (void)shell_process_measure_word_value(word.start, word.length,
                                           &executable_length);
    size_t type_inner_length = 0;
    (void)shell_netstring_encoded_length(executable_length, &type_inner_length);
    shell_processed_word_iterator_t sizing = iterator;
    shell_token_t argument;
    while (shell_processed_word_iterator_next(&sizing, &argument)) {
      size_t abbreviation_length = strlen(token_abbreviation(&argument));
      size_t record_length = 0;
      (void)shell_netstring_encoded_length(abbreviation_length, &record_length);
      type_inner_length += record_length;
    }
    size_t prefix_length = 0;
    (void)shell_netstring_write_prefix(raw_position, SIZE_MAX,
                                       executable_length, &prefix_length);
    char *raw_payload = raw_position + prefix_length;
    size_t written = 0;
    (void)shell_process_write_word_value(word.start, word.length, raw_payload,
                                         executable_length, &written);
    raw_position = raw_payload + written;
    *raw_position++ = ',';

    size_t type_prefix_length = 0;
    (void)shell_netstring_write_prefix(type_position, SIZE_MAX,
                                       type_inner_length, &type_prefix_length);
    type_position += type_prefix_length;
    (void)shell_netstring_write_prefix(type_position, SIZE_MAX,
                                       executable_length, &prefix_length);
    char *type_payload = type_position + prefix_length;
    (void)shell_process_write_word_value(word.start, word.length, type_payload,
                                         executable_length, &written);
    type_position = type_payload + written;
    *type_position++ = ',';
    while (shell_processed_word_iterator_next(&iterator, &argument)) {
      const char *abbreviation = token_abbreviation(&argument);
      size_t abbreviation_length = strlen(abbreviation);
      (void)shell_netstring_write_prefix(type_position, SIZE_MAX,
                                         abbreviation_length, &prefix_length);
      type_position += prefix_length;
      memcpy(type_position, abbreviation, abbreviation_length);
      type_position += abbreviation_length;
      *type_position++ = ',';
    }
    *type_position++ = ',';
  }
  *raw_position = '\0';
  *type_position = '\0';
  command->data = (unsigned char *)raw;
  command->length = command_total;
  type->data = (unsigned char *)typed;
  type->length = type_total;
  *subcommand_count = rendered_count;
  return SHELL_PROCESS_OK;

fail:
  return status;
}

shell_process_status_t shell_build_anomaly_netseqs_buffer(
    const char *command_line, size_t command_length,
    const shell_process_limits_t *limits, shell_netstring_buffer_t *command,
    shell_netstring_buffer_t *type, size_t *subcommand_count) {
  *subcommand_count = 0;
  if (!shell_source_operation_begin_owned(command_line, command_length))
    return SHELL_PROCESS_ENOMEM;
  shell_anomaly_stages_t stages = {0};
  shell_process_status_t status =
      shell_anomaly_stages_parse(command_line, command_length, limits, &stages);
  if (status == SHELL_PROCESS_OK)
    status = shell_build_anomaly_netseqs_from_stages(&stages, limits, command,
                                                     type, subcommand_count);
  shell_anomaly_stages_free(&stages);
  shell_source_operation_end();
  return status;
}
