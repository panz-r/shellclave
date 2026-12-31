#define _POSIX_C_SOURCE 200809L
/* Word decoding, allocation and diagnostic rendering. Public declarations stay
 * in shell_processor.h; private semantic-value declarations are in
 * shell_word_internal.h, and direct emitters share the inline decoder core. */
#include "alloc.h"
#include "shell_builtin_internal.h"
#include "shell_depgraph.h"
#include "shell_scalar_pattern_internal.h"
#include "shell_source_admission_internal.h"
#include "shell_source_internal.h"
#include "shell_test_grammar_internal.h"
#include "shell_test_internal.h"
#include "shell_word_decode_internal.h"
#include "shell_word_internal.h"
#include <stdlib.h>

typedef struct {
  shell_test_number_t positional;
  bool started, scalar, decimal_spelling;
} static_name_t;

static SHELL_NONNULL(2) bool name_byte(unsigned char byte, void *context) {
  static_name_t *name = context;
  if (!name->started) {
    name->started = true;
    name->scalar = shell_ascii_alpha(byte) || byte == '_';
    name->decimal_spelling = shell_ascii_digit(byte);
  } else {
    name->scalar &= shell_ascii_alnum(byte) || byte == '_';
    name->decimal_spelling &= shell_ascii_digit(byte);
  }
  shell_test_number_byte(&name->positional, byte);
  return true;
}

shell_word_name_kind_t shell_word_static_name_kind(const char *word,
                                                   size_t length) {
  static_name_t name = {0};
  if (shell_source_word_has_dynamic_syntax_in_context(
          word, length, SHELL_SOURCE_WORD_CONDITIONAL) ||
      !shell_source_visit_decoded_word(word, length, name_byte, &name))
    return SHELL_WORD_NAME_INVALID;
  if (name.scalar)
    return SHELL_WORD_NAME_SCALAR;
  return name.decimal_spelling ||
                 (name.positional.digits && !name.positional.invalid)
             ? SHELL_WORD_NAME_POSITIONAL
             : SHELL_WORD_NAME_INVALID;
}

static SHELL_NONNULL(1, 5) shell_process_status_t
    visit_word_mode(const char *text, size_t length,
                    shell_decoded_word_visitor_t visitor, void *context,
                    size_t *decoded_length, shell_source_ansi_mode_t mode) {
  *decoded_length = 0;

  decoded_word_sink_t sink = {
      .visitor = visitor,
      .visitor_context = context,
  };
  shell_process_status_t status = decode_shell_word(text, length, &sink, mode);
  *decoded_length = status == SHELL_PROCESS_OK ? sink.output_length : 0;
  return status;
}

/* Standalone allocating adapters need the same lexical backing as a complete
 * source parse. Internal semantic consumers already own their operation. */
static shell_process_status_t finish_word_scope(shell_process_status_t status) {
  shell_process_status_t resource =
      shell_process_resource_status(shell_source_resource_error());
  if (status != SHELL_PROCESS_ENOMEM && resource != SHELL_PROCESS_OK)
    status = resource;
  shell_source_operation_end();
  return status;
}

typedef struct {
  shell_decoded_word_visitor_t visitor;
  void *context;
} public_word_visitor_t;

static bool visit_application_byte(unsigned char byte, size_t offset,
                                   void *context) {
  public_word_visitor_t *visit = context;
  shell_source_suspension_t previous;
  shell_source_operation_suspend(&previous);
  bool next = visit->visitor(byte, offset, visit->context);
  shell_source_operation_restore(&previous);
  return next;
}

/* The application visitor may reenter another parser. Give this operation its
 * own index so the callback can lease the usual default backing independently.
 */
static shell_process_status_t begin_public_word_visit(
    const char *text, size_t length, shell_decoded_word_visitor_t visitor,
    shell_source_index_t **index, max_align_t *storage, size_t storage_words) {
  *index = NULL;
  shell_error_t begin = shell_source_operation_begin_owned_with(
      text, length, storage, storage_words);
  if (begin != SHELL_OK)
    return shell_process_resource_status(begin);
  if (visitor) {
    *index = malloc(sizeof(**index));
    if (!*index) {
      shell_source_operation_end();
      return SHELL_PROCESS_ENOMEM;
    }
    shell_source_operation_index(*index);
  }
  return SHELL_PROCESS_OK;
}

shell_process_status_t
shell_visit_decoded_word(const char *text, size_t length,
                         shell_decoded_word_visitor_t visitor, void *context,
                         size_t *decoded_length) {
  *decoded_length = 0;
  shell_source_index_t *index;
  SHELL_SOURCE_INLINE_STORAGE(inline_storage);
  const size_t inline_storage_words =
      sizeof inline_storage / sizeof *inline_storage;
  shell_process_status_t begin = begin_public_word_visit(
      text, length, visitor, &index, inline_storage, inline_storage_words);
  if (begin != SHELL_PROCESS_OK)
    return begin;
  public_word_visitor_t visit = {visitor, context};
  shell_process_status_t status =
      visit_word_mode(text, length, visitor ? visit_application_byte : NULL,
                      &visit, decoded_length, SHELL_SOURCE_ANSI_BYTES);
  status = finish_word_scope(status);
  free(index);
  if (status != SHELL_PROCESS_OK)
    *decoded_length = 0;
  return status;
}

shell_process_status_t
shell_process_visit_word_value(const char *text, size_t length,
                               shell_decoded_word_visitor_t visitor,
                               void *context, size_t *decoded_length) {
  return visit_word_mode(text, length, visitor, context, decoded_length,
                         SHELL_SOURCE_ANSI_WORD);
}

bool shell_word_visit_static_value(const char *text, size_t length,
                                   shell_decoded_word_visitor_t visitor,
                                   void *context, size_t *decoded_length) {
  *decoded_length = 0;
  if (shell_source_find_byte(text, '\0', length) ||
      shell_source_work_exhausted() ||
      shell_source_complete_word_is_dynamic(text, length))
    return false;
  return shell_process_visit_word_value(text, length, visitor, context,
                                        decoded_length) == SHELL_PROCESS_OK;
}

static SHELL_NONNULL(1, 5) bool visit_static_word(
    const char *text, size_t length, shell_decoded_word_visitor_t visitor,
    void *context, size_t *decoded_length, bool argument) {
  *decoded_length = 0;
  shell_source_index_t *index;
  SHELL_SOURCE_INLINE_STORAGE(inline_storage);
  const size_t inline_storage_words =
      sizeof inline_storage / sizeof *inline_storage;
  if (begin_public_word_visit(text, length, visitor, &index, inline_storage,
                              inline_storage_words) != SHELL_PROCESS_OK)
    return false;
  public_word_visitor_t visit = {visitor, context};
  /* This public predicate establishes that the entire span is one word,
   * unlike the low-level decoded-word API which assumes isolated input. */
  size_t after = 0;
  /* An erased continuation does not turn a leading comment into a word. */
  size_t first = shell_source_skip_escaped_line_endings(text, length, 0);
  bool valid =
      length != 0 && (first == length || text[first] != '#') &&
      shell_source_bytes_status(text, length) == SHELL_SOURCE_COMPLETE &&
      shell_source_skip_complete_shell_word(text, length, 0, &after) &&
      after == length &&
      !(argument ? shell_source_argument_has_dynamic_syntax(text, length)
                 : shell_source_complete_word_is_dynamic(text, length)) &&
      shell_process_visit_word_value(text, length, NULL, NULL,
                                     decoded_length) == SHELL_PROCESS_OK &&
      (!argument || *decoded_length ||
       !shell_source_word_is_elided(text, length));
  /* A successful prefix is meaningful only after establishing that the
   * complete static value exists. The low-level decoder deliberately permits
   * early termination before a later unsupported ANSI-C escape. */
  if (valid && visitor) {
    valid = !shell_source_scratch_exhausted() &&
            !shell_source_work_exhausted() &&
            shell_process_visit_word_value(text, length, visit_application_byte,
                                           &visit,
                                           decoded_length) == SHELL_PROCESS_OK;
  }
  shell_process_status_t status =
      finish_word_scope(valid ? SHELL_PROCESS_OK : SHELL_PROCESS_EPARSE);
  free(index);
  if (status != SHELL_PROCESS_OK)
    *decoded_length = 0;
  return status == SHELL_PROCESS_OK;
}

bool shell_visit_static_word(const char *text, size_t length,
                             shell_decoded_word_visitor_t visitor,
                             void *context, size_t *decoded_length) {
  return visit_static_word(text, length, visitor, context, decoded_length,
                           false);
}

bool shell_word_visit_static_argument(const char *text, size_t length,
                                      shell_decoded_word_visitor_t visitor,
                                      void *context, size_t *decoded_length) {
  return visit_static_word(text, length, visitor, context, decoded_length,
                           true);
}

/* A fragment may be a positional parameter in the common source decoder.
 * Both scalar-origin consumers require an ordinary named scalar. */
static SHELL_NONNULL(1, 3, 4) bool named_parameter_fragment(
    const char *text, size_t length, const char **name, size_t *name_length) {
  const char *matched;
  size_t size;
  if (!shell_source_word_parameter_name(text, length, &matched, &size) ||
      shell_ascii_digit((unsigned char)matched[0]))
    return false;
  *name = matched;
  *name_length = size;
  return true;
}

bool shell_word_whole_computed_argument(const char *text, size_t length) {
  size_t first = 0, last = length;
  if (length >= 2 && text[0] == '"' && text[length - 1u] == '"') {
    first = 1u;
    --last;
  }
  if (first == last || (text[first] != '$' && text[first] != '`'))
    return false;
  shell_source_substitution_scan_t scan = {0};
  size_t start, after;
  shell_source_substitution_kind_t kind;
  return shell_source_next_word_expansion(text, length, &scan, &start, &after,
                                          &kind) == SHELL_SOURCE_SCAN_FOUND &&
         start == first && after == last &&
         (kind == SHELL_SOURCE_SUBST_COMMAND ||
          kind == SHELL_SOURCE_SUBST_BACKTICK ||
          kind == SHELL_SOURCE_EXPANSION_ARITHMETIC) &&
         shell_source_next_word_expansion(text, length, &scan, &start, &after,
                                          &kind) == SHELL_SOURCE_SCAN_DONE;
}

unsigned char shell_word_special_reference(const char *text, size_t length,
                                           const char *names, bool quoted) {
  if (quoted) {
    if (length < 2u || text[0] != '"' || text[length - 1u] != '"')
      return 0;
    ++text;
    length -= 2u;
  }
  unsigned char name = 0;
  if (length == 2u && text[0] == '$')
    name = (unsigned char)text[1];
  else if (length == 4u && text[0] == '$' && text[1] == '{' && text[3] == '}')
    name = (unsigned char)text[2];
  return name && strchr(names, name) ? name : 0;
}

static SHELL_NONNULL(1, 3) bool positional_decimal_span(const char *name,
                                                        size_t width,
                                                        unsigned *index) {
  if (!width)
    return false;
  unsigned result = 0u;
  for (size_t j = 0; j < width; ++j) {
    if (!shell_ascii_digit((unsigned char)name[j]))
      return false;
    unsigned digit = (unsigned)(name[j] - '0');
    if (result > (SHELL_DEP_MAX_TOKENS - digit) / 10u)
      return false;
    result = result * 10u + digit;
  }
  if (!result)
    return false;
  *index = result;
  return true;
}

static SHELL_NONNULL(1, 3) bool positional_reference_fragment(const char *text,
                                                              size_t length,
                                                              unsigned *index) {
  const char *name;
  size_t width;
  return shell_source_word_parameter_name(text, length, &name, &width) &&
         positional_decimal_span(name, width, index);
}

bool shell_word_positional_length_reference(const char *text, size_t length,
                                            unsigned *index) {
  if (length >= 2u && text[0] == '"' && text[length - 1u] == '"') {
    ++text;
    length -= 2u;
  }
  return length >= 5u && !memcmp(text, "${#", 3u) && text[length - 1u] == '}' &&
         positional_decimal_span(text + 3u, length - 4u, index);
}

bool shell_word_bare_positional_reference(const char *text, size_t length,
                                          unsigned *index) {
  return positional_reference_fragment(text, length, index);
}
bool shell_word_quoted_positional_reference(const char *text, size_t length,
                                            unsigned *index) {
  return length >= 4u && text[0] == '"' && text[length - 1u] == '"' &&
         positional_reference_fragment(text + 1u, length - 2u, index);
}

bool shell_word_positional_assignment_reference(const char *text, size_t length,
                                                unsigned *index) {
  if (shell_word_special_reference(text, length, "#", true) ||
      shell_word_special_reference(text, length, "#", false)) {
    *index = 0u;
    return true;
  }
  return shell_word_quoted_positional_reference(text, length, index) ||
         positional_reference_fragment(text, length, index);
}

/* A quoted positional-list slice contributes the selected actual fields,
 * not one joined string. Offset zero includes the script's $0 and is outside
 * the ordinary reached positional frame. */
bool shell_word_quoted_positional_slice(const char *text, size_t length,
                                        shell_word_positional_slice_t *out) {
  if (length < 8u || text[0] != '"' || text[length - 1u] != '"')
    return false;
  const char *source = text + 1u;
  size_t end = length - 3u, start;
  if (!shell_scalar_transform_head(source, length - 2u, &start) ||
      start + 2u >= end || (source[start] != '@' && source[start] != '*') ||
      source[start + 1u] != ':')
    return false;
  size_t offset, limit;
  bool negative, bounded, negative_limit;
  if (!shell_scalar_constant_substring(source, end, start + 2u, &offset,
                                       &negative, &bounded, &limit,
                                       &negative_limit) ||
      (!offset && (!bounded || limit)) || negative_limit)
    return false;
  *out = (shell_word_positional_slice_t){offset, limit, bounded, negative,
                                         source[start] == '*'};
  return true;
}

bool shell_word_positional_exact_slice(shell_word_positional_slice_t slice,
                                       size_t count, size_t *start,
                                       size_t *selected) {
  if (slice.bounded && !slice.limit) {
    *start = *selected = 0u;
    return true;
  }
  if (!slice.offset)
    return false;
  size_t first;
  if (slice.negative) {
    if (slice.offset == count + 1u)
      return false;
    first = slice.offset > count + 1u ? count : count - slice.offset;
  } else
    first = slice.offset > count ? count : slice.offset - 1u;
  *start = first;
  *selected = count - first;
  if (slice.bounded && slice.limit < *selected)
    *selected = slice.limit;
  return true;
}

typedef struct {
  shell_word_positional_affix_t *out;
  bool vector, rejected;
} positional_affix_scan_t;

static bool positional_affix_byte(unsigned char byte, void *context) {
  positional_affix_scan_t *scan = context;
  size_t *length =
      scan->vector ? &scan->out->suffix_length : &scan->out->prefix_length;
  char *bytes = scan->vector ? scan->out->suffix : scan->out->prefix;
  if (!byte || *length == SHELL_POSITIONAL_AFFIX_BYTES || scan->rejected)
    return false;
  bytes[(*length)++] = (char)byte;
  return true;
}

static void positional_affix_fragment(const char *source, size_t length,
                                      bool quoted, void *context) {
  positional_affix_scan_t *scan = context;
  if (!quoted || scan->vector ||
      !shell_word_special_reference(source, length, "@", false))
    scan->rejected = true;
  else
    scan->vector = true;
}

/* A separate explicit empty quote pair contributes a scalar even when
 * the adjacent protected list is empty. Limit the proof to contiguous
 * empty pairs and one whole protected vector; never infer empty source
 * fragments from a decoder that only reports emitted bytes. */
static SHELL_NONNULL(1) bool positional_empty_sibling(const char *text,
                                                      size_t length) {
  size_t at = 0u;
  bool vector = false, empty = false;
  while (at < length) {
    size_t width = 0u;
    if (length - at >= 4u && !memcmp(text + at, "\"$@\"", 4u))
      width = 4u;
    else if (length - at >= 6u && !memcmp(text + at, "\"${@}\"", 6u))
      width = 6u;
    if (width) {
      if (vector)
        return false;
      vector = true;
      at += width;
    } else if (length - at >= 2u && (text[at] == '"' || text[at] == '\'') &&
               text[at + 1u] == text[at]) {
      empty = true;
      at += 2u;
    } else
      return false;
  }
  return vector && empty;
}

bool shell_word_repeated_positional_vectors(const char *text, size_t length,
                                            unsigned *count) {
  unsigned found = 0u;
  for (size_t at = 0u; at < length;) {
    if (length - at >= 4u && !memcmp(text + at, "\"$@\"", 4u))
      at += 4u;
    else if (length - at >= 6u && !memcmp(text + at, "\"${@}\"", 6u))
      at += 6u;
    else
      return false;
    if (++found > SHELL_DEP_MAX_TOKENS)
      return false;
  }
  if (found < 2u)
    return false;
  *count = found;
  return true;
}

bool shell_word_positional_affixes(const char *text, size_t length,
                                   shell_word_positional_affix_t *out) {
  out->prefix_length = out->suffix_length = 0u;
  positional_affix_scan_t scan = {.out = out};
  return shell_builtin_visit_word_mode(
             text, length, positional_affix_byte, positional_affix_fragment,
             &scan,
             SHELL_WORD_VISIT_POSITIONAL_VECTOR |
                 SHELL_WORD_VISIT_REJECT_EMPTY_PROCESS,
             NULL) &&
         scan.vector && !scan.rejected &&
         (out->prefix_length || out->suffix_length ||
          positional_empty_sibling(text, length));
}

bool shell_word_positional_join_width(const char *ifs, size_t length,
                                      shell_dep_entry_character_mode_t mode,
                                      size_t *width) {
  if (!length || (unsigned char)ifs[0] < 128u ||
      mode == SHELL_DEP_ENTRY_CHARACTERS_C_POSIX) {
    *width = length ? 1u : 0u;
    return true;
  }
  if (mode != SHELL_DEP_ENTRY_CHARACTERS_UTF8)
    return false;
  size_t decoded = shell_scalar_utf8_width(ifs, length);
  if (!decoded)
    return false;
  *width = decoded;
  return true;
}

typedef struct {
  unsigned char low[256];
  uint32_t high[32];
  unsigned high_count;
} shell_word_split_ifs_t;

enum { SPLIT_WHITE = 1u, SPLIT_OTHER = 2u };

static SHELL_NONNULL(1, 2, 4) unsigned split_ifs_class(
    const shell_word_split_ifs_t *ifs, const char *bytes, size_t length,
    size_t *width) {
  unsigned char byte = (unsigned char)bytes[0];
  *width = 1u;
  if (!ifs->high_count || byte < 128u)
    return ifs->low[byte];
  size_t decoded = shell_scalar_utf8_width(bytes, length);
  if (!decoded)
    return 0u; /* validated complete UTF-8 by caller */
  *width = decoded;
  uint32_t key = 0u;
  for (size_t j = 0; j < decoded; ++j)
    key = (key << 8u) | (unsigned char)bytes[j];
  for (unsigned j = 0; j < ifs->high_count; ++j)
    if (ifs->high[j] == key)
      return SPLIT_OTHER;
  return 0u;
}

static SHELL_NONNULL(1, 2,
                     4) void split_skip_white(const shell_word_split_ifs_t *ifs,
                                              const char *bytes, size_t length,
                                              size_t *at) {
  while (*at < length) {
    size_t width;
    if (split_ifs_class(ifs, bytes + *at, length - *at, &width) != SPLIT_WHITE)
      break;
    *at += width;
  }
}

bool shell_word_split_scalar_fields(const char *bytes, size_t length,
                                    const char *ifs, size_t ifs_length,
                                    shell_dep_entry_character_mode_t mode,
                                    shell_word_split_field_fn visit,
                                    void *context) {
  shell_word_split_ifs_t alphabet = {0};
  for (size_t j = 0; j < ifs_length;) {
    unsigned char byte = (unsigned char)ifs[j];
    if (!byte)
      return false;
    if (byte < 128u || mode == SHELL_DEP_ENTRY_CHARACTERS_C_POSIX) {
      alphabet.low[byte] = byte == ' ' || byte == '\t' || byte == '\n'
                               ? SPLIT_WHITE
                               : SPLIT_OTHER;
      ++j;
      continue;
    }
    if (mode != SHELL_DEP_ENTRY_CHARACTERS_UTF8)
      return false;
    size_t width = shell_scalar_utf8_width(ifs + j, ifs_length - j);
    if (!width ||
        alphabet.high_count == sizeof alphabet.high / sizeof *alphabet.high)
      return false;
    uint32_t key = 0u;
    for (size_t n = 0; n < width; ++n)
      key = (key << 8u) | (unsigned char)ifs[j + n];
    alphabet.high[alphabet.high_count++] = key;
    j += width;
  }
  if (alphabet.high_count && !shell_scalar_valid_literal_utf8(bytes, length))
    return false;
  /* Nonwhitespace separators include complete UTF-8 characters when that
   * mode is attested. Never split the bytes of another valid character. */
  size_t at = 0u;
  unsigned fields = 0u;
  split_skip_white(&alphabet, bytes, length, &at);
  while (at < length) {
    size_t start = at;
    while (at < length) {
      size_t width;
      if (split_ifs_class(&alphabet, bytes + at, length - at, &width))
        break;
      unsigned char byte = (unsigned char)bytes[at];
      if (!byte || strchr("*?[]()", byte))
        return false;
      at += width;
    }
    if (++fields > SHELL_DEP_MAX_TOKENS ||
        !visit(bytes + start, at - start, context))
      return false;
    split_skip_white(&alphabet, bytes, length, &at);
    if (at < length) {
      size_t width;
      if (split_ifs_class(&alphabet, bytes + at, length - at, &width) ==
          SPLIT_OTHER)
        at += width;
    }
    split_skip_white(&alphabet, bytes, length, &at);
  }
  return true;
}

bool shell_word_bare_plain_scalar_parameter(const char *text, size_t length,
                                            const char **name, size_t *width) {
  return shell_word_bare_named_parameter(text, length, name, width) &&
         shell_builtin_plain_scalar_name(*name, *width);
}
bool shell_word_bare_split_reference(const char *text, size_t length) {
  const char *name;
  size_t width;
  unsigned index;
  return (shell_word_bare_named_parameter(text, length, &name, &width) &&
          shell_builtin_plain_scalar_name(name, width)) ||
         shell_word_bare_positional_reference(text, length, &index) ||
         shell_word_special_reference(text, length, "@*", false);
}
bool shell_word_bare_named_parameter(const char *text, size_t length,
                                     const char **name, size_t *name_length) {
  return named_parameter_fragment(text, length, name, name_length);
}

bool shell_word_bare_match_reference(const char *text, size_t length,
                                     unsigned *slot) {
  static const char prefix[] = "${BASH_REMATCH[";
  size_t at = sizeof prefix - 1u;
  if (length != at + 3u || memcmp(text, prefix, at) ||
      (text[at] != '0' && text[at] != '1') || memcmp(text + at + 1u, "]}", 2u))
    return false;
  *slot = (unsigned)(text[at] - '0');
  return true;
}

bool shell_word_quoted_match_reference(const char *text, size_t length,
                                       unsigned *slot) {
  return length >= 2u && text[0] == '"' && text[length - 1u] == '"' &&
         shell_word_bare_match_reference(text + 1u, length - 2u, slot);
}

bool shell_word_quoted_named_parameter(const char *text, size_t length,
                                       const char **name, size_t *name_length) {
  return length >= 4 && text[0] == '"' && text[length - 1] == '"' &&
         named_parameter_fragment(text + 1, length - 2, name, name_length);
}

typedef struct {
  shell_word_named_reference_visitor_t visit;
  void *context;
  bool unproved;
  bool literal_byte;
} named_reference_scan_t;

static bool origin_ignore_literal(unsigned char byte, void *context) {
  (void)byte;
  (void)context;
  return true;
}

static SHELL_NONNULL(1, 4) void visit_origin_fragment(const char *word,
                                                      size_t length,
                                                      bool quoted,
                                                      void *context) {
  named_reference_scan_t *scan = context;
  const char *name;
  size_t size;
  if (!quoted || !named_parameter_fragment(word, length, &name, &size)) {
    scan->unproved = true;
    return;
  }
  scan->visit(name, size, scan->context);
}

/* Partial visitor output is not evidence unless the complete word passes. */
bool shell_word_visit_quoted_references(
    const char *text, size_t length,
    shell_word_named_reference_visitor_t visitor, void *context) {
  named_reference_scan_t scan = {.visit = visitor, .context = context};
  return shell_builtin_visit_origin_word(text, length, origin_ignore_literal,
                                         visit_origin_fragment, &scan) &&
         !scan.unproved;
}

/* Passive source shape only; unlike inversion, it is independent of
 * any observed literal. Keep one bounded name and the presence of affixes. */
typedef struct {
  const char *name;
  size_t width;
  bool literal, rejected;
} scalar_affix_shape_t;

static SHELL_NONNULL(2) bool scalar_affix_literal(unsigned char byte,
                                                  void *context) {
  scalar_affix_shape_t *shape = context;
  shape->literal = true;
  return byte != 0;
}

static SHELL_NONNULL(1, 4) void scalar_affix_reference(const char *text,
                                                       size_t length,
                                                       bool quoted,
                                                       void *context) {
  scalar_affix_shape_t *shape = context;
  const char *name;
  size_t width;
  if (shape->name || !quoted ||
      !named_parameter_fragment(text, length, &name, &width) ||
      !shell_builtin_plain_scalar_name(name, width)) {
    shape->rejected = true;
    return;
  }
  shape->name = name;
  shape->width = width;
}

bool shell_word_quoted_scalar_affix_name(const char *text, size_t length,
                                         const char **name, size_t *width) {
  scalar_affix_shape_t shape = {0};
  if (!shell_builtin_visit_origin_word(text, length, scalar_affix_literal,
                                       scalar_affix_reference, &shape) ||
      shape.rejected || !shape.name || !shape.literal)
    return false;
  *name = shape.name;
  *width = shape.width;
  return true;
}

/* One quoted ordinary scalar surrounded by fixed bytes is an injective
 * field composition. Stream the prefix comparison and retain only the
 * bounded remaining suffix; the recovered middle borrows the observed
 * field, never reinterprets its bytes as Bash source. */
typedef struct {
  const char *observed, *name;
  size_t length, prefix, suffix, name_length;
  char suffix_bytes[SHELL_SCALAR_OPERAND_BYTES];
  bool rejected, mismatch;
} inverse_scalar_word_t;

static bool inverse_scalar_literal(unsigned char byte, void *context) {
  inverse_scalar_word_t *word = context;
  if (word->rejected || !byte)
    return false;
  if (!word->name) {
    if (word->prefix >= word->length ||
        byte != (unsigned char)word->observed[word->prefix])
      word->mismatch = true;
    ++word->prefix;
  } else {
    if (word->suffix < sizeof word->suffix_bytes)
      word->suffix_bytes[word->suffix] = (char)byte;
    ++word->suffix;
  }
  return true;
}

static SHELL_NONNULL(1, 4) void inverse_scalar_fragment(const char *text,
                                                        size_t length,
                                                        bool quoted,
                                                        void *context) {
  inverse_scalar_word_t *word = context;
  const char *name;
  size_t width;
  if (word->name || !quoted ||
      !named_parameter_fragment(text, length, &name, &width) ||
      !shell_builtin_plain_scalar_name(name, width)) {
    word->rejected = true;
    return;
  }
  word->name = name;
  word->name_length = width;
}

typedef enum {
  INVERSE_SCALAR_UNPROVED,
  INVERSE_SCALAR_IMPOSSIBLE,
  INVERSE_SCALAR_EMPTY,
  INVERSE_SCALAR_NONEMPTY
} inverse_scalar_relation_t;

static SHELL_NONNULL(1, 3) inverse_scalar_relation_t
    inverse_scalar_relation(const char *text, size_t length,
                            inverse_scalar_word_t *word) {
  if (!shell_builtin_visit_origin_word(text, length, inverse_scalar_literal,
                                       inverse_scalar_fragment, word) ||
      word->rejected || !word->name || (!word->prefix && !word->suffix))
    return INVERSE_SCALAR_UNPROVED;
  /* A prefix mismatch is useful only after the complete source shape is
   * admitted. An overlong literal affix is impossible independently of
   * the scalar. Never read beyond the bounded retained suffix. */
  if (word->mismatch || word->prefix > word->length ||
      word->suffix > word->length - word->prefix)
    return INVERSE_SCALAR_IMPOSSIBLE;
  if (word->suffix > sizeof word->suffix_bytes)
    return INVERSE_SCALAR_UNPROVED;
  if (!shell_test_span_equal(word->suffix_bytes,
                             word->observed + word->length - word->suffix,
                             word->suffix))
    return shell_source_work_exhausted() ? INVERSE_SCALAR_UNPROVED
                                         : INVERSE_SCALAR_IMPOSSIBLE;
  return word->suffix == word->length - word->prefix ? INVERSE_SCALAR_EMPTY
                                                     : INVERSE_SCALAR_NONEMPTY;
}

bool shell_word_inverse_quoted_scalar_affix(
    const char *text, size_t length, const char *observed,
    size_t observed_length, const char **name, size_t *name_length,
    const char **value, size_t *value_length) {
  inverse_scalar_word_t word = {.observed = observed,
                                .length = observed_length};
  if (inverse_scalar_relation(text, length, &word) != INVERSE_SCALAR_NONEMPTY)
    return false;
  *name = word.name;
  *name_length = word.name_length;
  *value = observed + word.prefix;
  *value_length = observed_length - word.prefix - word.suffix;
  return true;
}

bool shell_word_quoted_scalar_affix_cannot_equal(const char *text,
                                                 size_t length,
                                                 const char *observed,
                                                 size_t observed_length) {
  inverse_scalar_word_t word = {.observed = observed,
                                .length = observed_length};
  return inverse_scalar_relation(text, length, &word) ==
         INVERSE_SCALAR_IMPOSSIBLE;
}

typedef struct {
  shell_word_scalar_lookup_fn lookup;
  shell_word_scalar_binding_lookup_fn binding;
  shell_word_positional_lookup_fn positional;
  void *context;
  shell_word_named_reference_visitor_t contributor;
  void *contributor_context;
  char *out;
  size_t capacity, used;
  shell_dep_entry_character_mode_t characters;
  bool saw, rejected, assignment, completed, measure;
} bound_quoted_word_t;

static SHELL_NONNULL(1,
                     2) void bound_scalar_contributes(bound_quoted_word_t *word,
                                                      const char *name,
                                                      size_t width) {
  unsigned index;
  if (word->contributor &&
      !(word->positional && positional_decimal_span(name, width, &index)))
    word->contributor(name, width, word->contributor_context);
}

static bool bound_quoted_literal(unsigned char byte, void *context) {
  bound_quoted_word_t *word = context;
  if (!byte || word->used == word->capacity || word->rejected)
    return false;
  if (!word->measure)
    word->out[word->used] = (char)byte;
  ++word->used;
  return true;
}

/* A known reaching scalar is set even when it is empty. The same source
 * selection grammar admits a plain literal alternative; never guess whether
 * an unknown scalar is unset or empty, and never evaluate nested expansion. */
static SHELL_NONNULL(1, 2, 4, 5) shell_word_scalar_binding_t
    bound_scalar_binding(bound_quoted_word_t *word, const char *name,
                         size_t width, const char **value, size_t *length) {
  if (word->binding)
    return word->binding(name, width, value, length, word->context);
  return word->lookup && word->lookup(name, width, value, length, word->context)
             ? SHELL_WORD_SCALAR_SET
             : SHELL_WORD_SCALAR_UNKNOWN;
}

static SHELL_NONNULL(1, 2, 4, 5) shell_word_scalar_binding_t
    bound_parameter_binding(bound_quoted_word_t *word, const char *name,
                            size_t width, const char **value, size_t *count) {
  unsigned index;
  if (word->positional && positional_decimal_span(name, width, &index))
    return word->positional(index, value, count, word->context);
  return bound_scalar_binding(word, name, width, value, count);
}

static SHELL_NONNULL(1, 2, 5) size_t
    bound_parameter_name_end(const bound_quoted_word_t *word,
                             const char *source, size_t end, size_t start,
                             size_t *width) {
  if (word->positional && start < end &&
      shell_ascii_digit((unsigned char)source[start])) {
    *width = 0u;
    size_t at = start;
    while (at < end && shell_ascii_digit((unsigned char)source[at])) {
      if (!shell_source_work_charge(1))
        return start;
      ++at;
    }
    unsigned index;
    if (!positional_decimal_span(source + start, at - start, &index))
      return start;
    *width = at - start;
    return at;
  }
  return shell_scalar_transform_name_end(source, end, start, width);
}

static SHELL_NONNULL(1, 3, 4, 5) bool bound_quoted_selection(
    const char *source, size_t length, bound_quoted_word_t *word,
    const char **value, size_t *count) {
  size_t start, width;
  if (!shell_scalar_transform_head(source, length, &start))
    return false;
  size_t end = length - 1u;
  size_t op = bound_parameter_name_end(word, source, end, start, &width);
  if (!width || width != op - start || op == end)
    return false;
  bool colon = source[op] == ':';
  op += colon;
  if (op == end || (source[op] != '-' && source[op] != '+'))
    return false;
  const char *alternative = source + op + 1u;
  size_t alternative_length = end - op - 1u;
  if (!shell_scalar_literal_selection_operand(alternative, alternative_length))
    return false;
  shell_word_scalar_binding_t binding =
      bound_parameter_binding(word, source + start, width, value, count);
  if (binding == SHELL_WORD_SCALAR_SET_BYTE_COUNT && word->measure &&
      source[op] == '-') {
    /* The known nonempty value wins either default form. Retain the
     * actual selected count, not the unused literal alternative. */
    *value = NULL;
    return true;
  }
  if (binding == SHELL_WORD_SCALAR_SET_OPAQUE ||
      binding == SHELL_WORD_SCALAR_SET_NONEMPTY ||
      binding == SHELL_WORD_SCALAR_SET_BYTE_COUNT) {
    /* A non-colon alternate only tests presence, not the value. */
    if ((colon && binding == SHELL_WORD_SCALAR_SET_OPAQUE) || source[op] != '+')
      return false;
    *value = alternative;
    *count = alternative_length;
    return true;
  }
  if (binding == SHELL_WORD_SCALAR_EMPTY_OR_UNSET) {
    if (!colon)
      return false;
    *value = alternative;
    *count = source[op] == '-' ? alternative_length : 0u;
    return true;
  }
  if (binding == SHELL_WORD_SCALAR_UNKNOWN)
    return false;
  bool present = binding == SHELL_WORD_SCALAR_SET && (!colon || *count);
  if (source[op] == '-') {
    if (!present) {
      *value = alternative;
      *count = alternative_length;
    } else if (!shell_ascii_digit((unsigned char)source[start]))
      bound_scalar_contributes(word, source + start, width);
  } else {
    *value = alternative;
    *count = present ? alternative_length : 0u;
  }
  return true;
}

/* A completed expansion of an ordinary proved-unset parameter follows
 * the empty scalar transform rules. Attempted expansion may instead
 * fail with nounset; retain that distinction in the caller's context. */
static SHELL_NONNULL(1, 2, 4, 5) bool bound_completed_scalar(
    bound_quoted_word_t *word, const char *name, size_t width,
    const char **value, size_t *length) {
  shell_word_scalar_binding_t binding =
      bound_parameter_binding(word, name, width, value, length);
  if (binding == SHELL_WORD_SCALAR_SET)
    return true;
  if ((binding != SHELL_WORD_SCALAR_UNSET &&
       binding != SHELL_WORD_SCALAR_EMPTY_OR_UNSET) ||
      !word->completed)
    return false;
  *value = "";
  *length = 0u;
  return true;
}

/* A quoted plain scalar length is a single decimal field. Apply the same
 * UTF-8/C bounds as the control-flow length observer, not the host locale. */
static SHELL_NONNULL(1, 3, 4,
                     5) bool bound_quoted_length(const char *source,
                                                 size_t length,
                                                 bound_quoted_word_t *word,
                                                 char *decimal, size_t *count) {
  if (length < 5u || memcmp(source, "${#", 3u) || source[length - 1u] != '}')
    return false;
  const char *bytes;
  size_t size;
  unsigned index;
  shell_word_scalar_binding_t binding;
  if (word->positional &&
      positional_decimal_span(source + 3u, length - 4u, &index)) {
    binding = word->positional(index, &bytes, &size, word->context);
    /* Completed length of a proved absent positional is zero; the same
     * ordinary unset handling below applies, not a byte-count guess. */
  } else {
    size_t width;
    size_t end =
        shell_scalar_transform_name_end(source, length - 1u, 3u, &width);
    if (!width || end != length - 1u || width != end - 3u ||
        !shell_word_scalar_name(source + 3u, width))
      return false;
    binding = bound_scalar_binding(word, source + 3u, width, &bytes, &size);
  }
  if (binding == SHELL_WORD_SCALAR_SET_BYTE_COUNT) {
    if (word->characters != SHELL_DEP_ENTRY_CHARACTERS_C_POSIX)
      return false; /* Equal byte counts need not have equal characters. */
  } else if (binding != SHELL_WORD_SCALAR_SET) {
    if ((binding != SHELL_WORD_SCALAR_UNSET &&
         binding != SHELL_WORD_SCALAR_EMPTY_OR_UNSET) ||
        !word->completed)
      return false;
    bytes = "";
    size = 0u;
  }
  if (word->characters != SHELL_DEP_ENTRY_CHARACTERS_C_POSIX) {
    shell_scalar_character_bounds_t bounds;
    if (!shell_scalar_character_bounds(bytes, size, &bounds))
      return false;
    if (word->characters == SHELL_DEP_ENTRY_CHARACTERS_UTF8 &&
        bounds.utf8_valid)
      size = bounds.lower;
    else if (bounds.lower != size)
      return false;
  }
  char reverse[3u * sizeof(size_t)];
  size_t used = 0;
  do {
    reverse[used++] = (char)('0' + size % 10u);
    size /= 10u;
  } while (size);
  for (size_t j = 0; j < used; ++j)
    decimal[j] = reverse[used - 1u - j];
  *count = used;
  return true;
}

/* Resolve a quoted constant-index substring with the shared scalar slice
 * semantics. In the either-character-mode contract both output bytes and
 * totality must agree. Malformed UTF-8 remains unknown unless C is fixed. */
static SHELL_NONNULL(1, 3, 4, 5) bool bound_quoted_substring(
    const char *source, size_t length, bound_quoted_word_t *word,
    const char **value, size_t *count) {
  size_t start, width;
  if (!shell_scalar_transform_head(source, length, &start))
    return false;
  size_t end = length - 1u;
  size_t op = bound_parameter_name_end(word, source, end, start, &width);
  if (!width || width != op - start || op == end || source[op] != ':' ||
      op + 1u == end || strchr("-+=?", source[op + 1u]))
    return false;
  size_t offset, limit;
  bool negative, bounded, negative_limit;
  if (!shell_scalar_constant_substring(source, end, op + 1u, &offset, &negative,
                                       &bounded, &limit, &negative_limit))
    return false;
  shell_word_scalar_binding_t binding =
      bound_parameter_binding(word, source + start, width, value, count);
  if (binding == SHELL_WORD_SCALAR_SET_BYTE_COUNT) {
    size_t first, last;
    if (word->characters != SHELL_DEP_ENTRY_CHARACTERS_C_POSIX ||
        !shell_scalar_slice_indices(offset, negative, bounded, limit,
                                    negative_limit, *count, &first, &last))
      return false;
    *count = last - first;
    if (!*count) {
      *value = "";
      return true;
    }
    *value = NULL;
    return word->measure;
  }
  if (binding != SHELL_WORD_SCALAR_SET) {
    if ((binding != SHELL_WORD_SCALAR_UNSET &&
         binding != SHELL_WORD_SCALAR_EMPTY_OR_UNSET) ||
        !word->completed)
      return false;
    *value = "";
    *count = 0u;
  }
  size_t first = 0, last = 0;
  if (word->characters != SHELL_DEP_ENTRY_CHARACTERS_UTF8 &&
      !shell_scalar_slice_indices(offset, negative, bounded, limit,
                                  negative_limit, *count, &first, &last))
    return false;
  if (word->characters != SHELL_DEP_ENTRY_CHARACTERS_C_POSIX) {
    shell_scalar_character_bounds_t bounds;
    size_t lo, hi, ufirst, ulast;
    if (!shell_scalar_character_bounds(*value, *count, &bounds) ||
        !bounds.utf8_valid ||
        !shell_scalar_slice_indices(offset, negative, bounded, limit,
                                    negative_limit, bounds.lower, &lo, &hi) ||
        !shell_scalar_utf8_slice(*value, *count, &bounds, lo, hi, &ufirst,
                                 &ulast))
      return false;
    if (word->characters == SHELL_DEP_ENTRY_CHARACTERS_UTF8) {
      first = ufirst;
      last = ulast;
    } else if (last - first != ulast - ufirst ||
               !shell_test_span_equal(*value + first, *value + ufirst,
                                      last - first))
      return false;
  }
  *value += first;
  *count = last - first;
  if (*count)
    if (!shell_ascii_digit((unsigned char)source[start]))
      bound_scalar_contributes(word, source + start, width);
  return true;
}

/* Use the established shell pattern matcher for plain bounded trim
 * patterns, including shortest vs. longest and prefix vs. suffix. Unlike
 * replacement, Bash trim is not affected by nocasematch. When the character
 * contract admits both C and UTF-8, compare the actual resulting spans. */
static SHELL_NONNULL(1, 3, 4, 5) bool bound_quoted_trim(
    const char *source, size_t length, bound_quoted_word_t *word,
    const char **value, size_t *count) {
  size_t start, width;
  if (!shell_scalar_transform_head(source, length, &start))
    return false;
  size_t end = length - 1u;
  size_t op = bound_parameter_name_end(word, source, end, start, &width);
  if (!width || width != op - start || op == end ||
      (source[op] != '#' && source[op] != '%'))
    return false;
  bool prefix = source[op] == '#';
  bool longest = op + 1u < end && source[op] == source[op + 1u];
  size_t pattern_start = op + 1u + longest;
  size_t pattern_length = end - pattern_start;
  const char *pattern = source + pattern_start;
  if (pattern_length > SHELL_SCALAR_PATTERN_BYTES ||
      !shell_scalar_trim_pattern(pattern, pattern_length) ||
      !bound_completed_scalar(word, source + start, width, value, count))
    return false;
  shell_scalar_pattern_atom_t atoms[SHELL_SCALAR_PATTERN_BYTES];
  size_t atoms_count =
      shell_scalar_pattern_atoms(pattern, pattern_length, atoms);
  const char *byte_value = *value, *utf8_value = *value;
  size_t byte_count = *count, utf8_count = *count;
  if (word->characters != SHELL_DEP_ENTRY_CHARACTERS_UTF8 &&
      !shell_scalar_pattern_match(atoms, atoms_count, prefix, longest, false,
                                  &byte_value, &byte_count, NULL))
    return false;
  if (word->characters != SHELL_DEP_ENTRY_CHARACTERS_C_POSIX) {
    if (!shell_scalar_valid_literal_utf8(*value, *count) ||
        !shell_scalar_pattern_match(atoms, atoms_count, prefix, longest, true,
                                    &utf8_value, &utf8_count, NULL))
      return false;
    if (word->characters == SHELL_DEP_ENTRY_CHARACTERS_UTF8) {
      byte_value = utf8_value;
      byte_count = utf8_count;
    } else if (byte_count != utf8_count ||
               !shell_test_span_equal(byte_value, utf8_value, byte_count))
      return false;
  }
  *value = byte_value;
  *count = byte_count;
  if (*count && !shell_ascii_digit((unsigned char)source[start]))
    bound_scalar_contributes(word, source + start, width);
  return true;
}

/* A completely framed pure arithmetic expansion emits one signed
 * decimal span through the existing constant-operand machinery. */
static SHELL_NONNULL(1, 3, 4) bool bound_arithmetic_bytes(const char *source,
                                                          size_t length,
                                                          char *decimal,
                                                          size_t *count) {
  size_t after = 0;
  *count = 0;
  return shell_source_dollar_arithmetic_open(source, length, 0, NULL) &&
         shell_scalar_constant_arithmetic_operand(source, length, &after,
                                                  decimal, count) &&
         after == length;
}

/* A launch-only argument may contain pure one-field scalar transforms
 * even when its bytes are not known. Use the same source grammar as the
 * exact value composer, but exclude required-value errors, assignment
 * operators, negative-length slice errors and every executable fragment. */
static SHELL_NONNULL(1) bool passive_quoted_transform_mode(const char *text,
                                                           size_t length,
                                                           bool positional) {
  unsigned index;
  if (positional && (positional_reference_fragment(text, length, &index) ||
                     shell_word_special_reference(text, length, "#*", false)))
    return true;
  const char *name;
  size_t width;
  if (named_parameter_fragment(text, length, &name, &width))
    return shell_word_scalar_name(name, width) &&
           shell_builtin_plain_scalar_name(name, width);
  if (shell_source_dollar_arithmetic_open(text, length, 0, NULL)) {
    char decimal[SHELL_SCALAR_OPERAND_BYTES];
    size_t written;
    return bound_arithmetic_bytes(text, length, decimal, &written);
  }
  size_t start;
  if (!shell_scalar_transform_head(text, length, &start))
    return false;
  size_t end = length - 1u;
  bool measure = text[start] == '#';
  start += measure;
  size_t at;
  if (positional && start < end &&
      shell_ascii_digit((unsigned char)text[start])) {
    at = start;
    while (at < end && shell_ascii_digit((unsigned char)text[at])) {
      if (!shell_source_work_charge(1u))
        return false;
      ++at;
    }
    width = at - start;
  } else
    at = shell_scalar_transform_name_end(text, end, start, &width);
  if (!width || at - start != width ||
      (!(positional && positional_decimal_span(text + start, width, &index)) &&
       (!shell_word_scalar_name(text + start, width) ||
        !shell_builtin_plain_scalar_name(text + start, width))))
    return false;
  if (measure)
    return at == end;
  if (at == end)
    return false;
  bool colon = text[at] == ':';
  at += colon;
  if (at == end)
    return false;
  char op = text[at];
  if (op == '+' || op == '-')
    return shell_scalar_literal_selection_operand(text + at + 1u,
                                                  end - at - 1u);
  if (colon && op != '?' && op != '=') {
    size_t offset, limit;
    bool negative, bounded, negative_limit;
    return shell_scalar_constant_substring(text, end, at, &offset, &negative,
                                           &bounded, &limit, &negative_limit) &&
           !negative_limit;
  }
  if (!colon && (op == '#' || op == '%')) {
    ++at;
    if (at < end && text[at] == op)
      ++at;
    return shell_scalar_trim_pattern(text + at, end - at);
  }
  return false;
}

static SHELL_NONNULL(1) bool passive_quoted_transform(const char *text,
                                                      size_t length) {
  return passive_quoted_transform_mode(text, length, false);
}

static SHELL_NONNULL(1, 4) void passive_quoted_fragment(const char *source,
                                                        size_t length,
                                                        bool quoted,
                                                        void *context) {
  bool *rejected = context;
  if (!quoted || !passive_quoted_transform(source, length))
    *rejected = true;
}

bool shell_word_passive_quoted_scalar_argument(const char *text,
                                               size_t length) {
  bool rejected = false;
  return shell_builtin_visit_word_mode(
             text, length, origin_ignore_literal, passive_quoted_fragment,
             &rejected,
             SHELL_WORD_VISIT_TEST_TRANSFORMS |
                 SHELL_WORD_VISIT_REJECT_EMPTY_PROCESS,
             NULL) &&
         !rejected;
}

static SHELL_NONNULL(1, 4) void passive_quoted_positional_fragment(
    const char *source, size_t length, bool quoted, void *context) {
  bool *rejected = context;
  if (!quoted || !passive_quoted_transform_mode(source, length, true))
    *rejected = true;
}

bool shell_word_passive_quoted_positional_argument(const char *text,
                                                   size_t length) {
  bool rejected = false;
  return shell_builtin_visit_word_mode(
             text, length, origin_ignore_literal,
             passive_quoted_positional_fragment, &rejected,
             SHELL_WORD_VISIT_POSITIONAL_TRANSFORMS |
                 SHELL_WORD_VISIT_TEST_TRANSFORMS |
                 SHELL_WORD_VISIT_REJECT_EMPTY_PROCESS,
             NULL) &&
         !rejected;
}

typedef struct {
  shell_word_named_reference_visitor_t named;
  shell_word_positional_reference_visitor_t positional;
  void *context;
  bool rejected;
} passive_positional_reference_scan_t;

static SHELL_NONNULL(1, 4) void passive_positional_reference_fragment(
    const char *source, size_t length, bool quoted, void *context) {
  passive_positional_reference_scan_t *scan = context;
  if (!quoted || !passive_quoted_transform_mode(source, length, true)) {
    scan->rejected = true;
    return;
  }
  if (shell_source_dollar_arithmetic_open(source, length, 0, NULL))
    return;
  unsigned index;
  if (shell_word_special_reference(source, length, "#", false))
    index = 0u;
  else if (shell_word_special_reference(source, length, "*", false))
    index = SHELL_WORD_POSITIONAL_JOINED_REQUEST;
  else if (!positional_reference_fragment(source, length, &index)) {
    const char *name;
    size_t width;
    if (named_parameter_fragment(source, length, &name, &width)) {
      scan->named(name, width, scan->context);
      return;
    }
    size_t start;
    if (!shell_scalar_transform_head(source, length, &start)) {
      scan->rejected = true;
      return;
    }
    size_t end = length - 1u;
    start += source[start] == '#';
    if (start < end && shell_ascii_digit((unsigned char)source[start])) {
      size_t at = start;
      while (at < end && shell_ascii_digit((unsigned char)source[at])) {
        if (!shell_source_work_charge(1u)) {
          scan->rejected = true;
          return;
        }
        ++at;
      }
      if (!positional_decimal_span(source + start, at - start, &index)) {
        scan->rejected = true;
        return;
      }
    } else {
      size_t at = shell_scalar_transform_name_end(source, end, start, &width);
      if (!width || at - start != width) {
        scan->rejected = true;
        return;
      }
      scan->named(source + start, width, scan->context);
      return;
    }
  }
  scan->positional(index, scan->context);
}

bool shell_word_visit_passive_positional_references(
    const char *text, size_t length, shell_word_named_reference_visitor_t named,
    shell_word_positional_reference_visitor_t positional, void *context) {
  passive_positional_reference_scan_t scan = {named, positional, context,
                                              false};
  return shell_builtin_visit_word_mode(
             text, length, origin_ignore_literal,
             passive_positional_reference_fragment, &scan,
             SHELL_WORD_VISIT_POSITIONAL_TRANSFORMS |
                 SHELL_WORD_VISIT_TEST_TRANSFORMS |
                 SHELL_WORD_VISIT_REJECT_EMPTY_PROCESS,
             NULL) &&
         !scan.rejected;
}

static SHELL_NONNULL(1, 4) void passive_assignment_fragment(const char *source,
                                                            size_t length,
                                                            bool quoted,
                                                            void *context) {
  (void)quoted; /* Assignment words do not split ordinary scalar reads. */
  named_reference_scan_t *scan = context;
  if (!passive_quoted_transform(source, length)) {
    scan->unproved = true;
    return;
  }
  if (!scan->visit ||
      shell_source_dollar_arithmetic_open(source, length, 0, NULL))
    return;
  const char *name;
  size_t width;
  if (!named_parameter_fragment(source, length, &name, &width)) {
    size_t start;
    if (!shell_scalar_transform_head(source, length, &start)) {
      scan->unproved = true;
      return;
    }
    start += source[start] == '#';
    size_t at =
        shell_scalar_transform_name_end(source, length - 1u, start, &width);
    if (!width || at - start != width) {
      scan->unproved = true;
      return;
    }
    name = source + start;
  }
  scan->visit(name, width, scan->context);
}

static bool passive_assignment_literal(unsigned char byte, void *context) {
  named_reference_scan_t *scan = context;
  scan->literal_byte |= byte != 0u;
  return true;
}

static SHELL_NONNULL(1, 3) bool visit_passive_assignment(
    const char *text, size_t length, named_reference_scan_t *scan) {
  if (memchr(text, '~', length) || memchr(text, '<', length) ||
      memchr(text, '>', length))
    return false;
  return shell_builtin_visit_word_mode(
             text, length, passive_assignment_literal,
             passive_assignment_fragment, scan,
             SHELL_WORD_VISIT_ASSIGNMENT_TRANSFORMS |
                 SHELL_WORD_VISIT_UNQUOTED_DYNAMIC |
                 SHELL_WORD_VISIT_REJECT_EMPTY_PROCESS,
             NULL) &&
         !scan->unproved;
}

static SHELL_NONNULL(1, 4) void passive_positional_assignment_fragment(
    const char *source, size_t length, bool quoted, void *context) {
  (void)quoted; /* The assignment context suppresses splitting. */
  bool *rejected = context;
  if (!passive_quoted_transform_mode(source, length, true) &&
      !shell_word_special_reference(source, length, "@", false))
    *rejected = true;
}

bool shell_word_passive_positional_assignment_value(const char *text,
                                                    size_t length) {
  if (memchr(text, '~', length) || memchr(text, '<', length) ||
      memchr(text, '>', length))
    return false;
  bool rejected = false;
  return shell_builtin_visit_word_mode(
             text, length, origin_ignore_literal,
             passive_positional_assignment_fragment, &rejected,
             SHELL_WORD_VISIT_POSITIONAL_TRANSFORMS |
                 SHELL_WORD_VISIT_POSITIONAL_VECTOR |
                 SHELL_WORD_VISIT_ASSIGNMENT_TRANSFORMS |
                 SHELL_WORD_VISIT_UNQUOTED_DYNAMIC |
                 SHELL_WORD_VISIT_REJECT_EMPTY_PROCESS,
             NULL) &&
         !rejected;
}

bool shell_word_passive_assignment_value(const char *text, size_t length) {
  named_reference_scan_t scan = {0};
  return visit_passive_assignment(text, length, &scan);
}

bool shell_word_assignment_has_literal_byte(const char *text, size_t length) {
  named_reference_scan_t scan = {0};
  return visit_passive_assignment(text, length, &scan) && scan.literal_byte;
}

bool shell_word_visit_assignment_references(
    const char *text, size_t length, shell_word_named_reference_visitor_t visit,
    void *context) {
  named_reference_scan_t scan = {.visit = visit, .context = context};
  return visit_passive_assignment(text, length, &scan);
}

static SHELL_NONNULL(1, 4) void bound_quoted_fragment(const char *source,
                                                      size_t length,
                                                      bool quoted,
                                                      void *context) {
  bound_quoted_word_t *word = context;
  const char *name, *value;
  size_t width, count;
  char decimal[SHELL_SCALAR_OPERAND_BYTES];
  unsigned index;
  bool known = false;
  if (!word->rejected && (quoted || word->assignment)) {
    if (named_parameter_fragment(source, length, &name, &width)) {
      shell_word_scalar_binding_t binding =
          bound_scalar_binding(word, name, width, &value, &count);
      known = binding == SHELL_WORD_SCALAR_SET;
      if (known)
        bound_scalar_contributes(word, name, width);
      else if (binding == SHELL_WORD_SCALAR_SET_BYTE_COUNT && word->measure)
        known = true;
      else if ((binding == SHELL_WORD_SCALAR_UNSET ||
                binding == SHELL_WORD_SCALAR_EMPTY_OR_UNSET) &&
               word->completed) {
        value = "";
        count = 0u;
        known = true;
      }
    } else if (word->positional && word->assignment &&
               shell_word_special_reference(source, length, "@", false)) {
      shell_word_scalar_binding_t binding =
          word->positional(SHELL_WORD_POSITIONAL_ASSIGNMENT_AT_REQUEST, &value,
                           &count, word->context);
      known = binding == SHELL_WORD_SCALAR_SET ||
              (word->measure && binding == SHELL_WORD_SCALAR_SET_BYTE_COUNT);
    } else if (word->positional &&
               shell_word_special_reference(source, length, "*", false)) {
      shell_word_scalar_binding_t binding = word->positional(
          SHELL_WORD_POSITIONAL_JOINED_REQUEST, &value, &count, word->context);
      known = binding == SHELL_WORD_SCALAR_SET ||
              (word->measure && binding == SHELL_WORD_SCALAR_SET_BYTE_COUNT);
    } else if (word->positional &&
               shell_word_special_reference(source, length, "#", false)) {
      known = word->positional(0u, &value, &count, word->context) ==
              SHELL_WORD_SCALAR_SET;
    } else if (word->positional &&
               positional_reference_fragment(source, length, &index)) {
      shell_word_scalar_binding_t binding =
          word->positional(index, &value, &count, word->context);
      known = binding == SHELL_WORD_SCALAR_SET ||
              (word->measure && binding == SHELL_WORD_SCALAR_SET_BYTE_COUNT);
      if ((binding == SHELL_WORD_SCALAR_UNSET ||
           binding == SHELL_WORD_SCALAR_EMPTY_OR_UNSET) &&
          word->completed) {
        /* An absent positional contributes an empty scalar on completed
         * expansion. The caller still owns nounset and setup failure. */
        value = "";
        count = 0u;
        known = true;
      }
    } else if (shell_source_dollar_arithmetic_open(source, length, 0, NULL)) {
      /* The same pure constant arithmetic proof used in parameter
       * operands emits signed decimal data, never reinterpreted syntax.
       * Source admission still rejects variable reads and mutations. */
      value = decimal;
      known = bound_arithmetic_bytes(source, length, decimal, &count);
    } else if (length >= 3u && !memcmp(source, "${#", 3u)) {
      value = decimal;
      known = bound_quoted_length(source, length, word, decimal, &count);
    } else
      known = bound_quoted_selection(source, length, word, &value, &count) ||
              bound_quoted_substring(source, length, word, &value, &count) ||
              bound_quoted_trim(source, length, word, &value, &count);
  }
  if (!known || count > word->capacity - word->used ||
      (value ? memchr(value, 0, count) != NULL : !word->measure)) {
    word->rejected = true;
    return;
  }
  word->saw = true;
  if (!word->measure)
    memcpy(word->out + word->used, value, count);
  word->used += count;
}

static SHELL_NONNULL(1, 9, 11) bool write_bound_scalar_word(
    const char *text, size_t length, shell_word_scalar_lookup_fn lookup,
    void *context, shell_dep_entry_character_mode_t characters,
    shell_word_named_reference_visitor_t contributor, void *contributor_context,
    bool assignment, char *destination, size_t capacity, size_t *written,
    shell_word_scalar_binding_lookup_fn binding, bool completed, bool measure,
    shell_word_positional_lookup_fn positional) {
  bound_quoted_word_t word = {.lookup = lookup,
                              .binding = binding,
                              .positional = positional,
                              .context = context,
                              .contributor = contributor,
                              .contributor_context = contributor_context,
                              .out = destination,
                              .capacity = capacity,
                              .characters = characters,
                              .assignment = assignment,
                              .completed = completed,
                              .measure = measure};
  /* Assignment context suppresses splitting, but tilde expansion and
   * process substitutions are not part of this bounded RHS grammar. */
  if (assignment && (memchr(text, '~', length) || memchr(text, '<', length) ||
                     memchr(text, '>', length)))
    return false;
  unsigned mode =
      SHELL_WORD_VISIT_TEST_TRANSFORMS | SHELL_WORD_VISIT_REJECT_EMPTY_PROCESS;
  if (positional) {
    mode |= SHELL_WORD_VISIT_POSITIONAL_TRANSFORMS;
    if (assignment)
      mode |= SHELL_WORD_VISIT_POSITIONAL_VECTOR;
  }
  if (assignment)
    mode |= SHELL_WORD_VISIT_UNQUOTED_DYNAMIC |
            SHELL_WORD_VISIT_ASSIGNMENT_TRANSFORMS;
  if (!shell_builtin_visit_word_mode(text, length, bound_quoted_literal,
                                     bound_quoted_fragment, &word, mode,
                                     NULL) ||
      word.rejected || !word.saw)
    return false;
  *written = word.used;
  return true;
}

bool shell_word_write_bound_quoted_argument(
    const char *text, size_t length, shell_word_scalar_lookup_fn lookup,
    void *context, shell_dep_entry_character_mode_t characters,
    char *destination, size_t capacity, size_t *written) {
  return write_bound_scalar_word(text, length, lookup, context, characters,
                                 NULL, NULL, false, destination, capacity,
                                 written, NULL, false, false, NULL);
}

bool shell_word_write_bound_assignment_value(
    const char *text, size_t length, shell_word_scalar_lookup_fn lookup,
    void *context, shell_dep_entry_character_mode_t characters,
    char *destination, size_t capacity, size_t *written) {
  return write_bound_scalar_word(text, length, lookup, context, characters,
                                 NULL, NULL, true, destination, capacity,
                                 written, NULL, false, false, NULL);
}

bool shell_word_write_bound_binding_value(
    const char *text, size_t length, shell_word_scalar_binding_lookup_fn lookup,
    void *context, shell_dep_entry_character_mode_t characters, bool assignment,
    char *destination, size_t capacity, size_t *written) {
  return write_bound_scalar_word(text, length, NULL, context, characters, NULL,
                                 NULL, assignment, destination, capacity,
                                 written, lookup, false, false, NULL);
}

bool shell_word_write_completed_binding_value(
    const char *text, size_t length, shell_word_scalar_binding_lookup_fn lookup,
    void *context, shell_dep_entry_character_mode_t characters, bool assignment,
    char *destination, size_t capacity, size_t *written) {
  return write_bound_scalar_word(text, length, NULL, context, characters, NULL,
                                 NULL, assignment, destination, capacity,
                                 written, lookup, true, false, NULL);
}

bool shell_word_write_completed_positional_value(
    const char *text, size_t length, shell_word_scalar_binding_lookup_fn lookup,
    shell_word_positional_lookup_fn positional, void *context,
    shell_dep_entry_character_mode_t characters, char *destination,
    size_t capacity, size_t *written) {
  return write_bound_scalar_word(text, length, NULL, context, characters, NULL,
                                 NULL, false, destination, capacity, written,
                                 lookup, true, false, positional);
}

bool shell_word_measure_completed_binding_value(
    const char *text, size_t length, shell_word_scalar_binding_lookup_fn lookup,
    void *context, shell_dep_entry_character_mode_t characters, bool assignment,
    size_t *written) {
  char unused;
  return write_bound_scalar_word(text, length, NULL, context, characters, NULL,
                                 NULL, assignment, &unused, SIZE_MAX, written,
                                 lookup, true, true, NULL);
}

bool shell_word_measure_completed_positional_value(
    const char *text, size_t length, shell_word_scalar_binding_lookup_fn lookup,
    shell_word_positional_lookup_fn positional, void *context,
    shell_dep_entry_character_mode_t characters, bool assignment,
    size_t *written) {
  char unused;
  return write_bound_scalar_word(text, length, NULL, context, characters, NULL,
                                 NULL, assignment, &unused, SIZE_MAX, written,
                                 lookup, true, true, positional);
}

typedef struct {
  char *out;
  size_t used, capacity;
  bool stopped;
} passive_prefix_t;
static bool passive_prefix_byte(unsigned char byte, void *context) {
  passive_prefix_t *prefix = context;
  if (!byte)
    return false;
  if (!prefix->stopped && prefix->used < prefix->capacity)
    prefix->out[prefix->used++] = (char)byte;
  return true;
}
static void passive_prefix_stop(const char *source, size_t length, bool quoted,
                                void *context) {
  (void)source;
  (void)length;
  (void)quoted;
  ((passive_prefix_t *)context)->stopped = true;
}
bool shell_word_passive_literal_prefix(const char *text, size_t length,
                                       char *destination, size_t capacity,
                                       size_t *written) {
  passive_prefix_t prefix = {.out = destination, .capacity = capacity};
  if (!shell_word_passive_quoted_positional_argument(text, length) ||
      !shell_builtin_visit_word_mode(
          text, length, passive_prefix_byte, passive_prefix_stop, &prefix,
          SHELL_WORD_VISIT_TEST_TRANSFORMS |
              SHELL_WORD_VISIT_POSITIONAL_TRANSFORMS |
              SHELL_WORD_VISIT_REJECT_EMPTY_PROCESS,
          NULL))
    return false;
  *written = prefix.used;
  return true;
}

typedef struct {
  char *out;
  size_t used, capacity, next;
} passive_suffix_t;
static bool passive_suffix_byte(unsigned char byte, void *context) {
  passive_suffix_t *suffix = context;
  if (!byte)
    return false;
  if (suffix->capacity) {
    suffix->out[suffix->next++] = (char)byte;
    if (suffix->next == suffix->capacity)
      suffix->next = 0u;
    if (suffix->used < suffix->capacity)
      ++suffix->used;
  }
  return true;
}
static void passive_suffix_reset(const char *source, size_t length, bool quoted,
                                 void *context) {
  (void)source;
  (void)length;
  (void)quoted;
  passive_suffix_t *suffix = context;
  suffix->used = suffix->next = 0u;
}
static SHELL_NONNULL(1) void reverse_suffix_bytes(char *bytes, size_t count) {
  for (size_t j = 0; j < count / 2u; ++j) {
    char saved = bytes[j];
    bytes[j] = bytes[count - 1u - j];
    bytes[count - 1u - j] = saved;
  }
}
bool shell_word_passive_literal_suffix(const char *text, size_t length,
                                       char *destination, size_t capacity,
                                       size_t *written) {
  passive_suffix_t suffix = {.out = destination, .capacity = capacity};
  if (!shell_word_passive_quoted_positional_argument(text, length) ||
      !shell_builtin_visit_word_mode(
          text, length, passive_suffix_byte, passive_suffix_reset, &suffix,
          SHELL_WORD_VISIT_TEST_TRANSFORMS |
              SHELL_WORD_VISIT_POSITIONAL_TRANSFORMS |
              SHELL_WORD_VISIT_REJECT_EMPTY_PROCESS,
          NULL))
    return false;
  if (suffix.used == capacity && suffix.next) {
    reverse_suffix_bytes(destination, suffix.next);
    reverse_suffix_bytes(destination + suffix.next, capacity - suffix.next);
    reverse_suffix_bytes(destination, capacity);
  }
  *written = suffix.used;
  return true;
}

typedef struct {
  const char *name;
  size_t length;
  bool matched;
} named_reference_match_t;

static SHELL_NONNULL(1, 3) void match_origin_reference(const char *name,
                                                       size_t length,
                                                       void *context) {
  named_reference_match_t *match = context;
  match->matched |=
      length == match->length && !memcmp(name, match->name, length);
}

bool shell_word_assignment_uses_scalar(const char *text, size_t length,
                                       const char *name, size_t name_length) {
  named_reference_match_t match = {name, name_length, false};
  return shell_word_visit_assignment_references(
             text, length, match_origin_reference, &match) &&
         match.matched;
}

bool shell_word_quoted_scalar_uses(const char *text, size_t length,
                                   const char *name, size_t name_length) {
  named_reference_match_t match = {name, name_length, false};
  return shell_word_visit_quoted_references(text, length,
                                            match_origin_reference, &match) &&
         match.matched;
}

typedef struct {
  const char *text;
  shell_word_reference_set_t *out;
  bool overflow;
} reference_collection_t;

static SHELL_NONNULL(1, 3) void collect_origin_reference(const char *name,
                                                         size_t length,
                                                         void *context) {
  reference_collection_t *collect = context;
  shell_word_reference_set_t *out = collect->out;
  if (collect->overflow)
    return;
  for (uint8_t i = 0; i < out->count; ++i) {
    shell_word_reference_span_t old = out->spans[i];
    if (old.length == length &&
        !memcmp(collect->text + old.offset, name, length))
      return;
  }
  if (out->count == SHELL_WORD_REFERENCE_SLOTS) {
    collect->overflow = true;
    return;
  }
  out->spans[out->count++] = (shell_word_reference_span_t){
      (uint16_t)(name - collect->text), (uint16_t)length};
}

shell_word_references_status_t
shell_word_collect_quoted_references(const char *text, size_t length,
                                     shell_word_reference_set_t *out) {
  out->count = 0;
  reference_collection_t collect = {text, out, false};
  if (!shell_word_visit_quoted_references(text, length,
                                          collect_origin_reference, &collect))
    return SHELL_WORD_REFERENCES_UNPROVED;
  return collect.overflow ? SHELL_WORD_REFERENCES_OVERFLOW
                          : SHELL_WORD_REFERENCES_COMPLETE;
}

static SHELL_NONNULL(1, 4) void visit_passive_quoted_read_fragment(
    const char *text, size_t length, bool quoted, void *context) {
  named_reference_scan_t *scan = context;
  if (!quoted) {
    scan->unproved = true;
    return;
  }
  passive_assignment_fragment(text, length, quoted, context);
}

/* This is read incidence of a complete passive argv word, unlike the
 * raw-source-origin collector. A literal fallback may read a name while
 * contributing none of its bytes; the actual renderer selects that later. */
shell_word_references_status_t
shell_word_collect_passive_quoted_read_references(
    const char *text, size_t length, shell_word_reference_set_t *out) {
  out->count = 0u;
  if (length > UINT16_MAX)
    return SHELL_WORD_REFERENCES_UNPROVED;
  reference_collection_t collect = {text, out, false};
  named_reference_scan_t scan = {.visit = collect_origin_reference,
                                 .context = &collect};
  if (!shell_builtin_visit_word_mode(text, length, origin_ignore_literal,
                                     visit_passive_quoted_read_fragment, &scan,
                                     SHELL_WORD_VISIT_TEST_TRANSFORMS |
                                         SHELL_WORD_VISIT_REJECT_EMPTY_PROCESS,
                                     NULL) ||
      scan.unproved)
    return SHELL_WORD_REFERENCES_UNPROVED;
  return collect.overflow ? SHELL_WORD_REFERENCES_OVERFLOW
                          : SHELL_WORD_REFERENCES_COMPLETE;
}

static SHELL_NONNULL(1, 4) void visit_assignment_copy_fragment(const char *text,
                                                               size_t length,
                                                               bool quoted,
                                                               void *context) {
  (void)quoted; /* Ordinary assignment RHS suppresses splitting. */
  named_reference_scan_t *scan = context;
  const char *name;
  size_t width;
  if (!named_parameter_fragment(text, length, &name, &width) ||
      !shell_builtin_plain_scalar_name(name, width)) {
    scan->unproved = true;
    return;
  }
  scan->visit(name, width, scan->context);
}

/* Plain concatenation contributes all selected named references without
 * needing their actual bytes. Transforms must instead use a bound value
 * proof: reading a parameter is not always contributing its data. */
shell_word_references_status_t
shell_word_collect_assignment_copy_references(const char *text, size_t length,
                                              shell_word_reference_set_t *out) {
  out->count = 0u;
  if (length > UINT16_MAX || memchr(text, '~', length) ||
      memchr(text, '<', length) || memchr(text, '>', length))
    return SHELL_WORD_REFERENCES_UNPROVED;
  reference_collection_t collect = {text, out, false};
  named_reference_scan_t scan = {.visit = collect_origin_reference,
                                 .context = &collect};
  if (!shell_builtin_visit_word_mode(text, length, origin_ignore_literal,
                                     visit_assignment_copy_fragment, &scan,
                                     SHELL_WORD_VISIT_UNQUOTED_DYNAMIC |
                                         SHELL_WORD_VISIT_REJECT_EMPTY_PROCESS,
                                     NULL) ||
      scan.unproved)
    return SHELL_WORD_REFERENCES_UNPROVED;
  return collect.overflow ? SHELL_WORD_REFERENCES_OVERFLOW
                          : SHELL_WORD_REFERENCES_COMPLETE;
}

/* A selected literal fallback is not the scalar's data, and a trim or
 * substring that erases the entire value supplies no bytes from it. Length
 * and arithmetic transformations are not raw-byte provenance. The proof
 * is provisional until the exact complete word materializes. */
shell_word_references_status_t shell_word_collect_bound_quoted_references(
    const char *text, size_t length, shell_word_scalar_lookup_fn lookup,
    void *context, shell_dep_entry_character_mode_t characters, char *scratch,
    size_t capacity, size_t *written, shell_word_reference_set_t *out) {
  out->count = 0;
  reference_collection_t collect = {text, out, false};
  if (!write_bound_scalar_word(text, length, lookup, context, characters,
                               collect_origin_reference, &collect, false,
                               scratch, capacity, written, NULL, false, false,
                               NULL))
    return SHELL_WORD_REFERENCES_UNPROVED;
  return collect.overflow ? SHELL_WORD_REFERENCES_OVERFLOW
                          : SHELL_WORD_REFERENCES_COMPLETE;
}

shell_word_references_status_t shell_word_collect_bound_assignment_references(
    const char *text, size_t length, shell_word_scalar_lookup_fn lookup,
    void *context, shell_dep_entry_character_mode_t characters, char *scratch,
    size_t capacity, size_t *written, shell_word_reference_set_t *out) {
  out->count = 0u;
  if (length > UINT16_MAX)
    return SHELL_WORD_REFERENCES_UNPROVED;
  reference_collection_t collect = {text, out, false};
  if (!write_bound_scalar_word(
          text, length, lookup, context, characters, collect_origin_reference,
          &collect, true, scratch, capacity, written, NULL, false, false, NULL))
    return SHELL_WORD_REFERENCES_UNPROVED;
  return collect.overflow ? SHELL_WORD_REFERENCES_OVERFLOW
                          : SHELL_WORD_REFERENCES_COMPLETE;
}

shell_word_references_status_t shell_word_collect_bound_binding_references(
    const char *text, size_t length, shell_word_scalar_binding_lookup_fn lookup,
    void *context, shell_dep_entry_character_mode_t characters, bool assignment,
    char *scratch, size_t capacity, size_t *written,
    shell_word_reference_set_t *out) {
  out->count = 0u;
  if (length > UINT16_MAX)
    return SHELL_WORD_REFERENCES_UNPROVED;
  reference_collection_t collect = {text, out, false};
  if (!write_bound_scalar_word(text, length, NULL, context, characters,
                               collect_origin_reference, &collect, assignment,
                               scratch, capacity, written, lookup, false, false,
                               NULL))
    return SHELL_WORD_REFERENCES_UNPROVED;
  return collect.overflow ? SHELL_WORD_REFERENCES_OVERFLOW
                          : SHELL_WORD_REFERENCES_COMPLETE;
}

shell_word_references_status_t shell_word_collect_completed_binding_references(
    const char *text, size_t length, shell_word_scalar_binding_lookup_fn lookup,
    void *context, shell_dep_entry_character_mode_t characters, bool assignment,
    char *scratch, size_t capacity, size_t *written,
    shell_word_reference_set_t *out) {
  out->count = 0u;
  if (length > UINT16_MAX)
    return SHELL_WORD_REFERENCES_UNPROVED;
  reference_collection_t collect = {text, out, false};
  if (!write_bound_scalar_word(text, length, NULL, context, characters,
                               collect_origin_reference, &collect, assignment,
                               scratch, capacity, written, lookup, true, false,
                               NULL))
    return SHELL_WORD_REFERENCES_UNPROVED;
  return collect.overflow ? SHELL_WORD_REFERENCES_OVERFLOW
                          : SHELL_WORD_REFERENCES_COMPLETE;
}

shell_word_references_status_t
shell_word_collect_completed_positional_references(
    const char *text, size_t length, shell_word_scalar_binding_lookup_fn lookup,
    shell_word_positional_lookup_fn positional, void *context,
    shell_dep_entry_character_mode_t characters, bool assignment, char *scratch,
    size_t capacity, size_t *written, shell_word_reference_set_t *out) {
  out->count = 0u;
  if (length > UINT16_MAX)
    return SHELL_WORD_REFERENCES_UNPROVED;
  reference_collection_t collect = {text, out, false};
  if (!write_bound_scalar_word(text, length, NULL, context, characters,
                               collect_origin_reference, &collect, assignment,
                               scratch, capacity, written, lookup, true, false,
                               positional))
    return SHELL_WORD_REFERENCES_UNPROVED;
  return collect.overflow ? SHELL_WORD_REFERENCES_OVERFLOW
                          : SHELL_WORD_REFERENCES_COMPLETE;
}

typedef struct {
  char *data;
  size_t used, capacity;
  bool overflow;
} literal_prefix_sink_t;

static SHELL_NONNULL(3) bool literal_prefix_byte(unsigned char byte,
                                                 size_t offset, void *context) {
  (void)offset;
  literal_prefix_sink_t *sink = context;
  if (sink->used == sink->capacity) {
    sink->overflow = true;
    return false;
  }
  sink->data[sink->used++] = (char)byte;
  return true;
}

bool shell_word_write_static_argument(const char *text, size_t length,
                                      char *destination, size_t capacity,
                                      size_t *written) {
  literal_prefix_sink_t sink = {.data = destination, .capacity = capacity};
  size_t decoded;
  if (!shell_word_visit_static_argument(text, length, literal_prefix_byte,
                                        &sink, &decoded) ||
      sink.overflow || sink.used != decoded)
    return false;
  *written = decoded;
  return true;
}

bool shell_word_write_assignment_literal(const char *value, size_t length,
                                         char *destination, size_t capacity,
                                         size_t *written) {
  *written = 0;
  if (!length)
    return true;
  /* Tilde after a colon and process substitutions can behave differently
   * in assignment context. This slice deliberately certifies neither. */
  if (memchr(value, '~', length) || memchr(value, '<', length) ||
      memchr(value, '>', length))
    return false;
  literal_prefix_sink_t sink = {.data = destination, .capacity = capacity};
  size_t decoded;
  if (!shell_visit_static_word(value, length, literal_prefix_byte, &sink,
                               &decoded) ||
      sink.overflow || sink.used != decoded)
    return false;
  *written = decoded;
  return true;
}

bool shell_dep_doc_write_literal_prefix(const shell_dep_doc_t *doc,
                                        char *destination, size_t capacity,
                                        size_t *written) {
  if (doc->flags & SHELL_DEP_DOC_FLAG_ENVVAR_APPEND) {
    *written = 0;
    return false;
  }
  return shell_word_write_assignment_literal(doc->value, doc->value_len,
                                             destination, capacity, written);
}

/* Unlike argv, an ordinary assignment RHS has no field splitting or
 * pathname generation. Only constant arithmetic is additionally admitted;
 * neither an unknown parameter nor a command substitution can become a
 * value witness through this path. Source-literal certificates stay separate.
 */
static SHELL_NONNULL(1, 4) void constant_assignment_fragment(const char *source,
                                                             size_t length,
                                                             bool quoted,
                                                             void *context) {
  (void)quoted;
  bound_quoted_word_t *word = context;
  char decimal[SHELL_SCALAR_OPERAND_BYTES];
  size_t count;
  if (word->rejected ||
      !bound_arithmetic_bytes(source, length, decimal, &count) ||
      count > word->capacity - word->used) {
    word->rejected = true;
    return;
  }
  memcpy(word->out + word->used, decimal, count);
  word->used += count;
  word->saw = true;
}

bool shell_dep_doc_write_exact_scalar_value(const shell_dep_doc_t *doc,
                                            char *destination, size_t capacity,
                                            size_t *written) {
  if (shell_dep_doc_write_literal_prefix(doc, destination, capacity, written))
    return true;
  *written = 0;
  if (doc->flags || !doc->value || memchr(doc->value, '~', doc->value_len) ||
      memchr(doc->value, '<', doc->value_len) ||
      memchr(doc->value, '>', doc->value_len))
    return false;
  bound_quoted_word_t word = {.out = destination, .capacity = capacity};
  if (!shell_builtin_visit_word_mode(doc->value, doc->value_len,
                                     bound_quoted_literal,
                                     constant_assignment_fragment, &word,
                                     SHELL_WORD_VISIT_UNQUOTED_DYNAMIC |
                                         SHELL_WORD_VISIT_REJECT_EMPTY_PROCESS,
                                     NULL) ||
      word.rejected || !word.saw)
    return false;
  *written = word.used;
  return true;
}

shell_process_status_t shell_measure_decoded_word(const char *text,
                                                  size_t length,
                                                  size_t *decoded_length) {
  return shell_visit_decoded_word(text, length, NULL, NULL, decoded_length);
}

shell_process_status_t
shell_process_measure_word_value(const char *text, size_t length,
                                 size_t *decoded_length) {
  return shell_process_visit_word_value(text, length, NULL, NULL,
                                        decoded_length);
}

static shell_process_status_t
write_decoded_word_body(const char *text, size_t length, char *destination,
                        size_t destination_size, size_t *written) {
  *written = 0;

  size_t decoded_length = 0;
  shell_process_status_t status = visit_word_mode(
      text, length, NULL, NULL, &decoded_length, SHELL_SOURCE_ANSI_BYTES);
  if (status != SHELL_PROCESS_OK)
    return status;
  if (destination_size < decoded_length)
    return SHELL_PROCESS_EOUTPUT_LIMIT;
  if (!decoded_length)
    return SHELL_PROCESS_OK;
  decoded_word_sink_t sink = {
      .destination = destination,
      .destination_size = destination_size,
  };
  status = decode_shell_word(text, length, &sink, SHELL_SOURCE_ANSI_BYTES);
  if (status != SHELL_PROCESS_OK)
    return status;
  if (sink.output_length != decoded_length)
    return SHELL_PROCESS_EPARSE;
  *written = sink.output_length;
  return SHELL_PROCESS_OK;
}

shell_process_status_t shell_write_decoded_word(const char *text, size_t length,
                                                char *destination,
                                                size_t destination_size,
                                                size_t *written) {
  SHELL_SOURCE_INLINE_STORAGE(inline_storage);

  *written = 0;
  shell_error_t begin =
      SHELL_SOURCE_OPERATION_BEGIN_OWNED(inline_storage, text, length);
  if (begin != SHELL_OK)
    return shell_process_resource_status(begin);
  shell_process_status_t status = finish_word_scope(write_decoded_word_body(
      text, length, destination, destination_size, written));
  if (status != SHELL_PROCESS_OK)
    *written = 0;
  return status;
}

shell_process_status_t shell_process_write_word_value(const char *text,
                                                      size_t length,
                                                      char *destination,
                                                      size_t destination_size,
                                                      size_t *written) {
  *written = 0;
  decoded_word_sink_t sink = {
      .destination = destination,
      .destination_size = destination_size,
  };
  shell_process_status_t status =
      decode_shell_word(text, length, &sink, SHELL_SOURCE_ANSI_WORD);
  if (status == SHELL_PROCESS_OK)
    *written = sink.output_length;
  return status;
}

static shell_process_status_t
render_processed_word(const char *text, size_t length, char *destination,
                      size_t destination_size, size_t *written) {
  *written = 0;
  if ((destination == NULL) && (destination_size != 0))
    return SHELL_PROCESS_EINPUT;

  decoded_word_sink_t sink = {
      .destination = destination,
      .destination_size = destination_size,
  };
  shell_process_status_t status =
      decode_shell_word(text, length, &sink, SHELL_SOURCE_ANSI_WORD);
  if (status == SHELL_PROCESS_OK)
    *written = sink.output_length;
  return status;
}

shell_process_status_t shell_measure_processed_word(const char *text,
                                                    size_t length,
                                                    size_t *processed_length) {
  SHELL_SOURCE_INLINE_STORAGE(inline_storage);

  *processed_length = 0;
  shell_error_t begin =
      SHELL_SOURCE_OPERATION_BEGIN_OWNED(inline_storage, text, length);
  if (begin != SHELL_OK)
    return shell_process_resource_status(begin);
  shell_process_status_t status = finish_word_scope(
      render_processed_word(text, length, NULL, 0, processed_length));
  if (status != SHELL_PROCESS_OK)
    *processed_length = 0;
  return status;
}

shell_process_status_t
shell_write_processed_word(const char *text, size_t length, char *destination,
                           size_t destination_size, size_t *written) {
  SHELL_SOURCE_INLINE_STORAGE(inline_storage);

  *written = 0;

  shell_error_t begin =
      SHELL_SOURCE_OPERATION_BEGIN_OWNED(inline_storage, text, length);
  if (begin != SHELL_OK)
    return shell_process_resource_status(begin);
  shell_process_status_t status = finish_word_scope(render_processed_word(
      text, length, destination, destination_size, written));
  if (status != SHELL_PROCESS_OK)
    *written = 0;
  return status;
}

static shell_process_status_t decode_word_body(const char *text, size_t length,
                                               char **decoded,
                                               size_t *decoded_length) {
  *decoded = NULL;
  *decoded_length = 0;

  shell_process_status_t status = visit_word_mode(
      text, length, NULL, NULL, decoded_length, SHELL_SOURCE_ANSI_BYTES);
  if (status != SHELL_PROCESS_OK)
    return status;
  if (*decoded_length == SIZE_MAX) {
    *decoded_length = 0;
    return SHELL_PROCESS_EOVERFLOW;
  }
  *decoded = malloc(*decoded_length + 1);
  if (!*decoded) {
    *decoded_length = 0;
    return SHELL_PROCESS_ENOMEM;
  }
  /* The private destination is sized from the preceding measure. Decode
   * directly rather than invoking the public preflight-and-write API again. */
  decoded_word_sink_t sink = {
      .destination = *decoded,
      .destination_size = *decoded_length,
  };
  status = decode_shell_word(text, length, &sink, SHELL_SOURCE_ANSI_BYTES);
  /* Never publish the measured length of bytes that were not initialized by
   * the write pass. A disagreement is a failed decode, not a partial word. */
  if (status == SHELL_PROCESS_OK && sink.output_length != *decoded_length)
    status = SHELL_PROCESS_EPARSE;
  if (status != SHELL_PROCESS_OK) {
    free(*decoded);
    *decoded = NULL;
    *decoded_length = 0;
    return status;
  }
  (*decoded)[sink.output_length] = '\0';
  return SHELL_PROCESS_OK;
}

shell_process_status_t shell_decode_word(const char *text, size_t length,
                                         char **decoded,
                                         size_t *decoded_length) {
  SHELL_SOURCE_INLINE_STORAGE(inline_storage);

  *decoded = NULL;
  *decoded_length = 0;
  shell_error_t begin =
      SHELL_SOURCE_OPERATION_BEGIN_OWNED(inline_storage, text, length);
  if (begin != SHELL_OK)
    return shell_process_resource_status(begin);
  shell_process_status_t status = finish_word_scope(
      decode_word_body(text, length, decoded, decoded_length));
  if (status != SHELL_PROCESS_OK) {
    free(*decoded);
    *decoded = NULL;
    *decoded_length = 0;
  }
  return status;
}
