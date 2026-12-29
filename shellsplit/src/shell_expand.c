#include "shell_arithmetic_internal.h"
#include "shell_conditional_internal.h"
#include "shell_expand_internal.h"
#include "shell_netstring.h"
#include "shell_source_internal.h"
#include "shell_word_internal.h"
#include <stdint.h>
#include <string.h>

shell_positional_word_t shell_expand_positional_word(const char *text,
                                                     size_t length) {
  switch (shell_word_special_reference(text, length, "@*", true)) {
  case '@':
    return SHELL_POSITIONAL_WORD_VECTOR;
  case '*':
    return SHELL_POSITIONAL_WORD_JOINED;
  default:
    return SHELL_POSITIONAL_WORD_OTHER;
  }
}

#define SHELL_EXPAND_CAPACITY                                                  \
  (SHELL_DEP_MAX_NODES * SHELL_DEP_MAX_TOKENS + SHELL_DEP_MAX_EDGES)

static size_t shell_expand_capacity(size_t length) {
  return length < SHELL_EXPAND_CAPACITY ? length + 1 : SHELL_EXPAND_CAPACITY;
}

/* Keep sizing and partitioning in the same checked offset domain. The base
 * workspace is aligned for both the cache and the resolver. */
static SHELL_NONNULL(2, 3, 4) bool expand_cache_layout(size_t length,
                                                       size_t *entry_bytes,
                                                       size_t *offset_bytes,
                                                       size_t *total) {
  size_t capacity = shell_expand_capacity(length);
  if (capacity >
      (SIZE_MAX - SHELL_DEP_MAX_NODES) / sizeof(shell_expand_entry_t))
    return false;
  size_t entries =
      capacity * sizeof(shell_expand_entry_t) + SHELL_DEP_MAX_NODES;
  size_t alignment = shell_dep_workspace_alignment();
  if (length >= SIZE_MAX / sizeof(uint32_t))
    return false;
  size_t offsets = (length + 1) * sizeof(uint32_t);
  if (offsets > SIZE_MAX - entries)
    return false;
  size_t used = entries + offsets;
  size_t padding = -used & (alignment - 1);
  if (padding > SIZE_MAX - used)
    return false;
  *entry_bytes = entries;
  *offset_bytes = offsets;
  *total = used + padding;
  return true;
}

bool shell_expand_cache_size(size_t length, size_t *size) {
  size_t entries, offsets;
  *size = 0;
  return expand_cache_layout(length, &entries, &offsets, size);
}

/* The partitioned evaluation tail is aligned for Shellsplit's workspace.
 * Retain the expansion cache at its front and align the remaining resolver
 * workspace once; both regions live until evaluation returns. */
bool shell_expand_cache_init(shell_expand_word_netargv_fn expand, void *context,
                             const char *source, size_t length,
                             bool measure_display, void *workspace,
                             size_t workspace_size, shell_expand_cache_t *cache,
                             void **resolver_workspace,
                             size_t *resolver_workspace_size) {
  size_t entry_bytes, offset_bytes, used;
  if (!expand_cache_layout(length, &entry_bytes, &offset_bytes, &used) ||
      used > workspace_size)
    return false;
  size_t capacity = shell_expand_capacity(length);
  *cache = (shell_expand_cache_t){
      .expand = expand,
      .context = context,
      .measure_display = measure_display,
      .source = source,
      .length = length,
      .capacity = capacity,
      .offsets = (uint32_t *)((char *)workspace + entry_bytes),
      .unresolved_paths =
          (uint8_t *)workspace + capacity * sizeof(shell_expand_entry_t),
      .entries = workspace,
  };
  memset(cache->offsets, 0, offset_bytes);
  *resolver_workspace = (unsigned char *)workspace + used;
  *resolver_workspace_size = workspace_size - used;
  return true;
}

/* word is within cache's immutable source; its offset indexes the initialized
 * source-sized table. Entries remain immutable until evaluation returns. */
const shell_dep_word_value_t *
shell_expand_lookup(const shell_expand_cache_t *cache, const char *word) {
  uint32_t handle = cache->offsets[(size_t)(word - cache->source)];
  return handle ? &cache->entries[handle - 1].value : NULL;
}

/* Canonical framing and resource arithmetic are checked once here, at the
 * callback boundary. value has zero-initialized count/display/first metadata;
 * netargv is the callback's possibly empty byte span. Successful metadata is
 * consumed without revalidation. */
static SHELL_NONNULL(1) bool shell_expand_validate(
    shell_dep_word_value_t *value, bool path, bool measure_display) {
  shell_netstring_iter_t iter;
  if (shell_netstring_iter_init(&iter, value->netargv, value->length) !=
      SHELL_NETSTRING_OK)
    return false;
  shell_netstring_view_t view;
  shell_netstring_status_t status;
  while ((status = shell_netstring_iter_next(&iter, &view)) ==
         SHELL_NETSTRING_OK) {
    if (value->pathname_evidence &&
        value->pathname_evidence != SHELL_WORD_PATHNAME_LITERAL_FIELDS &&
        !view.payload_length)
      return false;
    if (path && !measure_display &&
        memchr(view.payload, 0, view.payload_length))
      return false;
    if (!value->count) {
      value->first = (const char *)view.payload;
      value->first_length = view.payload_length;
    }
    size_t width = measure_display && value->count != 0;
    for (size_t i = 0; measure_display && i < view.payload_length; i++) {
      unsigned char byte = view.payload[i];
      if (path && !byte)
        return false;
      size_t n = shell_expand_display_byte_plain(byte) ? 1 : 4;
      if (width > SIZE_MAX - n)
        return false;
      width += n;
    }
    if (value->display_length > SIZE_MAX - width)
      return false;
    value->display_length += width;
    value->count++;
  }
  return status == SHELL_NETSTRING_DONE;
}

/* Resource errors belong to the parser, not the application callback.
 * Match public graph precedence: allocation failure first, then work limit,
 * scratch reservation, and structural limit. */
static shell_dep_error_t expand_resource_error(void) {
  if (shell_source_allocation_failed())
    return SHELL_DEP_EWORKSPACE;
  if (shell_source_work_exhausted())
    return SHELL_DEP_ETRUNC;
  if (shell_source_scratch_exhausted())
    return SHELL_DEP_EWORKSPACE;
  return shell_source_structural_exhausted() ? SHELL_DEP_ETRUNC : SHELL_DEP_OK;
}

static bool expand_pathname_inert_byte(unsigned char byte) {
  return shell_ascii_alnum(byte) || (byte && strchr("_./:-+@%", byte));
}

/* An unquoted escape protects exactly the following literal byte, or
 * removes an escaped newline. Neither can introduce an active pattern. */
static SHELL_NONNULL(1, 3) bool expand_pathname_literal_byte(const char *text,
                                                             size_t limit,
                                                             size_t *position) {
  unsigned char byte = (unsigned char)text[*position];
  size_t width = 1u;
  if (byte == '\\') {
    if (limit - *position < 2u || !text[*position + 1u] ||
        (unsigned char)text[*position + 1u] >= 128u)
      return false;
    width = 2u;
  } else if (!expand_pathname_inert_byte(byte)) {
    return false;
  }
  if (!shell_source_work_charge(width))
    return false;
  *position += width;
  return true;
}

/* Scan each inert gap once. A quoted span can extend over several
 * fragments; the fragment cursor independently validates what is active
 * inside it. The literal cursor then skips that entire protected span. */
static SHELL_NONNULL(1, 4) bool expand_pathname_literal_prefix(const char *text,
                                                               size_t length,
                                                               size_t limit,
                                                               size_t *cursor) {
  while (*cursor < limit) {
    unsigned char byte = (unsigned char)text[*cursor];
    if (byte == '\'' || byte == '"') {
      size_t after;
      if (!shell_source_skip_complete_quoted_text(text, length, *cursor,
                                                  (char)byte, &after))
        return false;
      *cursor = after;
    } else if (!expand_pathname_literal_byte(text, limit, cursor)) {
      return false;
    }
  }
  return true;
}

/* Keep nested value syntax within one bounded lexical attestation. */
enum { PATHNAME_SELECTION_DEPTH = 3 };

static SHELL_NONNULL(1) bool expand_pathname_scalar_fragments(
    const char *word, size_t length, unsigned selection_depth,
    bool need_unquoted);

/* Substring indices are lexically bounded canonical decimal fields, not
 * expressions to evaluate here. Keep arithmetic, names and substitutions
 * out of the callback's pathname-provenance grammar. */
static SHELL_NONNULL(1, 3) bool expand_pathname_decimal_offset(
    const char *text, size_t end, size_t *position, bool allow_negative) {
  size_t cursor = *position;
  while (cursor < end && (text[cursor] == ' ' || text[cursor] == '\t'))
    ++cursor;
  if (cursor < end && text[cursor] == '-' && !allow_negative)
    return false;
  if (cursor < end && (text[cursor] == '+' || text[cursor] == '-'))
    ++cursor;
  size_t digit = cursor;
  while (cursor < end && shell_ascii_digit((unsigned char)text[cursor]))
    ++cursor;
  size_t width = cursor - digit;
  if (!width || width > 9u || (width > 1u && text[digit] == '0'))
    return false;
  while (cursor < end && (text[cursor] == ' ' || text[cursor] == '\t'))
    ++cursor;
  if (!shell_source_work_charge(cursor - *position))
    return false;
  *position = cursor;
  return true;
}

static SHELL_NONNULL(1) bool expand_pathname_substring(const char *text,
                                                       size_t end,
                                                       size_t cursor,
                                                       bool positional) {
  if (!expand_pathname_decimal_offset(text, end, &cursor, true))
    return false;
  if (cursor == end)
    return true;
  return text[cursor++] == ':' && shell_source_work_charge(1) &&
         expand_pathname_decimal_offset(text, end, &cursor, !positional) &&
         cursor == end;
}

static SHELL_NONNULL(1) bool expand_pathname_scalar_selection(
    const char *text, size_t length, unsigned depth, bool pattern_source);

static SHELL_NONNULL(1, 2) bool expand_pathname_operand_reference(
    const char *text, const shell_word_fragment_view_t *fragment,
    unsigned depth) {
  /* The shared fragment scanner consumed the complete ANSI-C quote.
   * In particular, its literal slash cannot split a replacement. */
  if (fragment->kind == SHELL_WORD_FRAGMENT_ANSI_C)
    return true;
  const char *name;
  size_t name_length;
  const char *part = text + fragment->start;
  size_t width = fragment->after - fragment->start;
  return fragment->kind == SHELL_WORD_FRAGMENT_PARAMETER &&
         (shell_source_word_parameter_name(part, width, &name, &name_length) ||
          expand_pathname_scalar_selection(part, width, depth, false));
}

/* Keep literal extended-pattern framing inside an attested parameter
 * operand. Use the shared Bash boundary; do not extend the scalar operand
 * grammar to dynamic fragments inside a group. In pattern substitution,
 * Bash's replacement delimiter remains a separate lexical restriction. */
static SHELL_NONNULL(1, 5) bool expand_pathname_literal_pattern_group(
    const char *text, size_t end, size_t cursor, bool slash_terminates,
    size_t *after) {
  size_t stop;
  if (!shell_source_skip_literal_extglob(text, end, cursor, &stop) ||
      !shell_source_work_charge(stop - cursor))
    return false;
  for (size_t j = cursor; j < stop; ++j) {
    unsigned char byte = (unsigned char)text[j];
    if (!byte || strchr("$`<>&;", byte) || (slash_terminates && byte == '/'))
      return false;
  }
  *after = stop;
  return true;
}

/* A scalar matcher consumes its pattern; replacement data can introduce
 * new pattern bytes into the outer word. Either may read an ordinary scalar.
 * An unquoted ampersand in replacement data can replay the matched bytes
 * under patsub_replacement. This is eligibility for outer-word attestation,
 * never a local guess about the setting, replacement or pathname result.
 * Nested selections use the same bounded scalar grammar; their literal or
 * quote-protected data need not be a pathname source of their own. */
static SHELL_NONNULL(1, 7) bool expand_pathname_scalar_operand(
    const char *text, size_t cursor, size_t end, bool replacement,
    bool slash_terminates, unsigned depth, size_t *stop) {
  size_t start = cursor;
  while (cursor < end && !(slash_terminates && text[cursor] == '/')) {
    unsigned char byte = (unsigned char)text[cursor];
    if (byte == '\'' || byte == '"') {
      size_t after;
      if (!shell_source_skip_complete_quoted_text(text, end, cursor, (char)byte,
                                                  &after))
        return false;
      cursor = after;
    } else if (shell_source_extglob_open(text, end, cursor, NULL)) {
      size_t after;
      if (!expand_pathname_literal_pattern_group(text, end, cursor,
                                                 slash_terminates, &after))
        return false;
      cursor = after;
    } else if (byte == '$') {
      shell_word_fragment_scan_t scan = {.position = cursor};
      shell_word_fragment_view_t fragment;
      if (!shell_source_next_word_fragment(text, end, &scan, &fragment) ||
          fragment.start != cursor)
        return false;
      cursor = fragment.after;
    } else if (byte &&
               (strchr("*?[]!^", byte) || (replacement && byte == '&'))) {
      if (!shell_source_work_charge(1))
        return false;
      ++cursor;
    } else if (!expand_pathname_literal_byte(text, end, &cursor)) {
      return false;
    }
  }
  shell_word_fragment_scan_t scan = {0};
  shell_word_fragment_view_t fragment;
  size_t width = cursor - start;
  while (shell_source_next_word_fragment(text + start, width, &scan, &fragment))
    if (!expand_pathname_operand_reference(text + start, &fragment, depth))
      return false;
  if (scan.position != width || scan.quote)
    return false;
  *stop = cursor;
  return true;
}

/* The first unprotected slash after the matcher separates its operands;
 * later directory separators belong to the replacement. The matcher
 * controls transformations of the scalar but is not itself expanded as
 * a pathname, and supplies no evidence about the resulting fields. */
static SHELL_NONNULL(1) bool expand_pathname_replacement(const char *text,
                                                         size_t end,
                                                         size_t cursor,
                                                         unsigned depth) {
  if (cursor < end &&
      (text[cursor] == '/' || text[cursor] == '#' || text[cursor] == '%'))
    ++cursor;
  size_t stop;
  if (!expand_pathname_scalar_operand(text, cursor, end, false, true, depth,
                                      &stop) ||
      stop == cursor)
    return false;
  return stop == end || (shell_source_work_charge(1) &&
                         expand_pathname_scalar_operand(
                             text, stop + 1u, end, true, false, depth, &stop));
}

/* These transformations may leave or introduce pathname syntax in
 * the resulting word. A positional-list matcher and replacement obey
 * the same bounded scalar operand grammar as a named scalar; this
 * never declares how many fields an element contributes. */
static SHELL_NONNULL(1) bool expand_pathname_pattern_transform(const char *text,
                                                               size_t end,
                                                               size_t cursor,
                                                               unsigned char op,
                                                               unsigned depth) {
  if (op == '/')
    return expand_pathname_replacement(text, end, cursor, depth);
  if (cursor < end && (unsigned char)text[cursor] == op)
    ++cursor;
  size_t stop;
  return expand_pathname_scalar_operand(text, cursor, end, false, false, depth,
                                        &stop);
}

static bool expand_pathname_pattern_operator(unsigned char op) {
  return op == '/' || op == '#' || op == '%' || op == '^' || op == ',';
}

/* A nonmutating default can pass through the original scalar. An alternate
 * instead contributes only its selected value operand: an ordinary unquoted
 * scalar there can introduce a pattern, while literal or quoted bytes cannot.
 * The callback must still attest the entire word, not just the branch. */
static SHELL_NONNULL(1) bool expand_pathname_scalar_selection(
    const char *text, size_t length, unsigned depth, bool pattern_source) {
  if (!depth || length < 5u || text[0] != '$' || text[1] != '{')
    return false;
  unsigned char first = (unsigned char)text[2];
  if (!shell_ascii_alnum(first) && first != '_')
    return false;
  size_t end = length - 1u, cursor;
  bool indirect, length_query;
  if (shell_source_skip_parameter_head(text, length, 2u, &cursor, &indirect,
                                       &length_query) !=
      SHELL_SOURCE_PARAMETER_COMPLETE)
    return false;
  bool has_colon = cursor < end && text[cursor] == ':';
  if (has_colon && ++cursor < end && text[cursor] != '+' && text[cursor] != '-')
    return expand_pathname_substring(text, end, cursor, false);
  if (cursor >= end)
    return false;
  unsigned char op = (unsigned char)text[cursor++];
  if (expand_pathname_pattern_operator(op))
    return expand_pathname_pattern_transform(text, end, cursor, op, depth - 1u);
  /* A case-only transformation can retain pattern bytes after changing
   * the scalar. Other @ transformations may quote or reframe the result. */
  if (op == '@')
    return end - cursor == 1u && strchr("ULu", text[cursor]);
  if (op != '+' && op != '-')
    return false;
  return expand_pathname_scalar_fragments(
      text + cursor, end - cursor, depth - 1u, pattern_source && op == '+');
}

/* Leading home and directory prefixes are separate from pattern-bearing
 * bytes. Only recognize an ordinary unquoted prefix ending in slash here;
 * the resolver, not this lexical gate, determines its expanded bytes. */
static SHELL_NONNULL(1) size_t
    expand_pathname_tilde_affix(const char *word, size_t length) {
  size_t end = 1u;
  if (end < length && (word[end] == '+' || word[end] == '-')) {
    ++end;
  } else {
    while (end < length) {
      unsigned char byte = (unsigned char)word[end];
      if (!shell_ascii_alnum(byte) && byte != '_' && byte != '-')
        break;
      if (!shell_source_work_charge(1))
        return 0;
      ++end;
    }
  }
  return end < length && word[end] == '/' && shell_source_work_charge(2) ? end
                                                                         : 0;
}

/* An outer list can be plain, have a literal slice or use an element
 * transformation with bounded scalar operands. No nested list, indirect
 * form, reframing operator or computed slice is admitted here. */
static SHELL_NONNULL(1) bool expand_pathname_positional_list(const char *text,
                                                             size_t length,
                                                             unsigned depth) {
  if (!depth)
    return false;
  if (length <= 4u)
    return shell_word_special_reference(text, length, "@*", false) != 0;
  if (text[0] != '$' || text[1] != '{' || (text[2] != '@' && text[2] != '*') ||
      text[length - 1u] != '}')
    return false;
  unsigned char op = (unsigned char)text[3];
  if (expand_pathname_pattern_operator(op))
    return expand_pathname_pattern_transform(text, length - 1u, 4u, op,
                                             depth - 1u);
  size_t end = length - 1u, cursor = 3u;
  bool colon = op == ':';
  if (colon)
    op = (unsigned char)text[++cursor];
  /* A nonmutating default can pass through the positional list.
   * An alternate can glob only through its own unquoted scalar value.
   * Admit neither a nested list nor a side effect in the chosen word. */
  if (cursor < end && (op == '+' || op == '-')) {
    ++cursor;
    return expand_pathname_scalar_fragments(text + cursor, end - cursor,
                                            depth - 1u, op == '+');
  }
  /* A sign adjacent to the first colon is selection syntax, not an offset. */
  return colon && cursor < end &&
         expand_pathname_substring(text, end, cursor, true);
}

/* Bound whole-word default/alternate chains with the same depth allowance
 * as scalar operands. Every selected word must be exactly one parameter
 * fragment: no affixes, quote changes, argument re-framing or second list.
 * The callback, not this syntax check, attests the resulting fields. */
static SHELL_NONNULL(1) bool expand_pathname_list_selection(const char *text,
                                                            size_t length) {
  for (unsigned depth = PATHNAME_SELECTION_DEPTH; depth > 1u; --depth) {
    if (length < 7u || text[0] != '$' || text[1] != '{' ||
        text[length - 1u] != '}' ||
        (!shell_ascii_alnum((unsigned char)text[2]) && text[2] != '_'))
      return false;
    size_t cursor;
    bool indirect, length_query;
    if (shell_source_skip_parameter_head(text, length, 2u, &cursor, &indirect,
                                         &length_query) !=
            SHELL_SOURCE_PARAMETER_COMPLETE ||
        indirect || length_query)
      return false;
    size_t end = length - 1u;
    if (cursor < end && text[cursor] == ':')
      ++cursor;
    if (cursor >= end || (text[cursor] != '+' && text[cursor] != '-'))
      return false;
    ++cursor;
    text += cursor;
    length = end - cursor;
    shell_word_fragment_scan_t scan = {0};
    shell_word_fragment_view_t fragment;
    if (!shell_source_next_word_fragment(text, length, &scan, &fragment) ||
        fragment.kind != SHELL_WORD_FRAGMENT_PARAMETER || fragment.quote ||
        fragment.start || fragment.after != length)
      return false;
    if (expand_pathname_positional_list(text, length, depth - 1u))
      return true;
  }
  return false;
}

/* Ordinary scalars may be joined with quote-protected ordinary scalars
 * or literals. At least one unquoted reference can introduce a pattern;
 * caller evidence classifies the entire word at every reaching state. */
static SHELL_NONNULL(1) bool expand_pathname_scalar_fragments(
    const char *word, size_t length, unsigned selection_depth,
    bool need_unquoted) {
  size_t cursor =
      selection_depth == PATHNAME_SELECTION_DEPTH && length && word[0] == '~'
          ? expand_pathname_tilde_affix(word, length)
          : 0;
  shell_word_fragment_scan_t scan = {.position = cursor};
  shell_word_fragment_view_t fragment;
  bool unquoted = false, positional = false;
  while (shell_source_next_word_fragment(word, length, &scan, &fragment)) {
    const char *name;
    size_t name_length;
    const char *part = word + fragment.start;
    size_t width = fragment.after - fragment.start;
    if (!expand_pathname_literal_prefix(word, length, fragment.start, &cursor))
      return false;
    if (fragment.kind == SHELL_WORD_FRAGMENT_ANSI_C) {
      cursor = fragment.after;
      continue;
    }
    if (fragment.kind != SHELL_WORD_FRAGMENT_PARAMETER)
      return false;
    /* One outer unquoted positional list may be joined with admitted
     * nonmutating scalar expansions. An affix need not apply to every
     * field, and a substitution may contribute no bytes. Only the exact
     * resolver attests resulting fields. A list is not a scalar operand
     * and cannot appear inside a matcher, replacement or another list. */
    bool whole_selection = selection_depth == PATHNAME_SELECTION_DEPTH &&
                           !fragment.quote && fragment.start == 0u &&
                           fragment.after == length &&
                           expand_pathname_list_selection(part, width);
    if (expand_pathname_positional_list(part, width,
                                        PATHNAME_SELECTION_DEPTH) ||
        whole_selection) {
      if (positional || fragment.quote ||
          selection_depth != PATHNAME_SELECTION_DEPTH)
        return false;
      positional = true;
    } else if (!shell_source_word_parameter_name(part, width, &name,
                                                 &name_length)) {
      if (!expand_pathname_scalar_selection(part, width, selection_depth,
                                            !fragment.quote))
        return false;
    }
    if (!fragment.quote) {
      cursor = fragment.after;
      unquoted = true;
    }
  }
  return (!need_unquoted || unquoted) && scan.position == length &&
         !scan.quote &&
         expand_pathname_literal_prefix(word, length, length, &cursor);
}

/* Quoted fragments may be joined with inert literal bytes without
 * introducing a pathname pattern. Do not look through an unquoted
 * expansion, brace, tilde or metacharacter. The shared quote walker
 * owns substitutions and escapes inside each protected fragment. */
static SHELL_NONNULL(1) bool expand_pathname_quotes_cover_word(const char *word,
                                                               size_t length) {
  bool protected = false;
  size_t position = 0;
  while (position < length) {
    unsigned char byte = (unsigned char)word[position];
    if (byte == '\"' || byte == '\'') {
      size_t after;
      if (!shell_source_skip_complete_quoted_text(word, length, position,
                                                  (char)byte, &after))
        return false;
      protected |= byte == '\"';
      position = after;
    } else if (byte == '$') {
      size_t after;
      if (!shell_source_skip_complete_ansi_c_quote(word, length, position,
                                                   &after))
        return false;
      protected = true;
      position = after;
    } else if (!expand_pathname_literal_byte(word, length, &position)) {
      return false;
    }
  }
  return protected;
}

/* request supplies unchanged parser spans within context's original source.
 * context is the initialized evaluation cache; both are required storage. */
const shell_dep_word_value_t *
shell_expand_resolve(const shell_dep_expand_request_t *request, void *context) {
  shell_expand_cache_t *cache = context;
  /* A refused result terminates this resolution session. In particular a
   * missing handle is not an invitation to invoke the callback again, and a
   * cached value cannot disguise a resource failure. */
  if (cache->error != SHELL_DEP_OK)
    return NULL;
  shell_dep_error_t resource = expand_resource_error();
  if (resource != SHELL_DEP_OK) {
    cache->error = resource;
    return NULL;
  }
  size_t offset = (size_t)(request->word - cache->source);
  uint32_t handle = cache->offsets[offset];
  if (handle)
    return &cache->entries[handle - 1].value;
  if (cache->count == cache->capacity) {
    cache->error = SHELL_DEP_ETRUNC;
    return NULL;
  }
  shell_expand_entry_t *entry = &cache->entries[cache->count++];
  *entry = (shell_expand_entry_t){0};
  cache->offsets[offset] = (uint32_t)cache->count;
  /* Arguments and redirect operands share the argument-context expansion
   * rule; redirect purpose still controls resolver eligibility below. */
  if (request->purpose == SHELL_EXPAND_WORD_CONDITIONAL_ARITHMETIC) {
    shell_arithmetic_scalar_result_t facts =
        shell_conditional_arithmetic_operand(
            request->word, request->word_length, NULL, 0, false, NULL, NULL);
    entry->value.dynamic = facts.references || facts.unresolved;
  } else if (request->purpose == SHELL_EXPAND_WORD_CASE_SUBJECT)
    entry->value.dynamic = shell_source_word_has_dynamic_syntax_in_context(
        request->word, request->word_length, SHELL_SOURCE_WORD_CASE);
  else
    entry->value.dynamic = request->purpose == SHELL_EXPAND_WORD_CONDITIONAL
                               ? shell_conditional_word_dynamic(
                                     request->word, request->word_length)
                               : shell_source_argument_has_dynamic_syntax(
                                     request->word, request->word_length);
  resource = expand_resource_error();
  if (resource != SHELL_DEP_OK) {
    cache->error = resource;
    goto refused;
  }
  if (!entry->value.dynamic || !request->eligible || !cache->expand)
    return &entry->value;
  size_t pathname_match_count = 0, pathname_match_mask = 0;
  size_t pathname_unmatched_mask = 0, pathname_unmatched_count = 0;
  size_t pathname_run_start = 0, pathname_run_length = 0;
  size_t pathname_fallback_suffix = 0;
  shell_expand_word_request_t query = {
      .source = cache->source,
      .source_length = cache->length,
      .word_offset = (size_t)(request->word - cache->source),
      .word_length = request->word_length,
      .owner_offset = (size_t)(request->owner - cache->source),
      .owner_length = request->owner_length,
      .purpose = request->purpose,
      .cwd = request->cwd_known ? request->cwd : NULL,
      .cwd_known = request->cwd_known,
      .cwd_absolute = request->cwd_absolute,
      .pathname_match_count = &pathname_match_count,
      .pathname_match_mask = &pathname_match_mask,
      .pathname_unmatched_mask = &pathname_unmatched_mask,
      .pathname_unmatched_count = &pathname_unmatched_count,
      .pathname_match_run_start = &pathname_run_start,
      .pathname_match_run_length = &pathname_run_length,
      .pathname_fallback_suffix_length = &pathname_fallback_suffix,
  };
  shell_source_suspension_t previous;
  shell_source_operation_suspend(&previous);
  shell_expand_status_t status = cache->expand(
      &query, &entry->value.netargv, &entry->value.length, cache->context);
  shell_source_operation_restore(&previous);
  if (status == SHELL_EXPAND_UNRESOLVED) {
    entry->value.netargv = NULL;
    entry->value.length = 0;
    return &entry->value;
  }
  bool classified =
      status == SHELL_EXPAND_RESOLVED_PATHNAME_FALLBACKS_WITH_LITERALS;
  bool erased = status == SHELL_EXPAND_RESOLVED_PATHNAME_ERASED;
  if (classified || erased ||
      status == SHELL_EXPAND_RESOLVED_PATHNAME_LITERAL_FIELDS ||
      status == SHELL_EXPAND_RESOLVED_PATHNAME_MATCHES ||
      status == SHELL_EXPAND_RESOLVED_PATHNAME_UNMATCHED ||
      status == SHELL_EXPAND_RESOLVED_PATHNAME_MIXED ||
      status == SHELL_EXPAND_RESOLVED_PATHNAME_ALL_UNMATCHED ||
      status == SHELL_EXPAND_RESOLVED_PATHNAME_MATCHES_WITH_LITERALS) {
    /* Resolution authenticates the complete argument contribution.
     * Eligibility records only that this source can contribute a pattern. */
    if (request->purpose != SHELL_EXPAND_WORD_ARGUMENT ||
        (!shell_source_word_has_glob(request->word, request->word_length) &&
         !shell_source_word_has_parameter_value_glob(request->word,
                                                     request->word_length) &&
         !expand_pathname_scalar_fragments(request->word, request->word_length,
                                           PATHNAME_SELECTION_DEPTH, true)))
      goto rejected;
    switch (status) {
    case SHELL_EXPAND_RESOLVED_PATHNAME_ERASED:
      entry->value.pathname_evidence = SHELL_WORD_PATHNAME_ERASED;
      break;
    case SHELL_EXPAND_RESOLVED_PATHNAME_MATCHES:
      entry->value.pathname_evidence = SHELL_WORD_PATHNAME_MATCHED;
      break;
    case SHELL_EXPAND_RESOLVED_PATHNAME_MIXED:
      entry->value.pathname_evidence = SHELL_WORD_PATHNAME_MIXED;
      break;
    case SHELL_EXPAND_RESOLVED_PATHNAME_MATCHES_WITH_LITERALS:
      entry->value.pathname_evidence =
          SHELL_WORD_PATHNAME_MATCHES_WITH_LITERALS;
      break;
    case SHELL_EXPAND_RESOLVED_PATHNAME_FALLBACKS_WITH_LITERALS:
      entry->value.pathname_evidence = SHELL_WORD_PATHNAME_CLASSIFIED_FALLBACKS;
      break;
    case SHELL_EXPAND_RESOLVED_PATHNAME_LITERAL_FIELDS:
      entry->value.pathname_evidence = SHELL_WORD_PATHNAME_LITERAL_FIELDS;
      break;
    default:
      entry->value.pathname_evidence = SHELL_WORD_PATHNAME_UNMATCHED;
      break;
    }
  } else if (status != SHELL_EXPAND_RESOLVED) {
    goto rejected;
  }
  /* Bound aggregate external input before inspecting the callback's bytes. */
  size_t limit =
      cache->length >= SIZE_MAX / 64 ? SIZE_MAX : (cache->length + 1) * 64;
  if (entry->value.length > limit - cache->payload_bytes) {
    shell_source_work_fail();
    cache->error = SHELL_DEP_ETRUNC;
    goto refused;
  }
  cache->payload_bytes += entry->value.length;
  if (!shell_source_work_charge(entry->value.length)) {
    cache->error = SHELL_DEP_ETRUNC;
    goto refused;
  }
  if (!shell_expand_validate(&entry->value,
                             request->purpose != SHELL_EXPAND_WORD_ARGUMENT ||
                                 entry->value.pathname_evidence,
                             cache->measure_display))
    goto rejected;
  if (erased ? entry->value.count != 0
             : entry->value.pathname_evidence &&
                   (!entry->value.count ||
                    (status == SHELL_EXPAND_RESOLVED_PATHNAME_UNMATCHED &&
                     entry->value.count != 1) ||
                    (shell_word_has_mixed_pathname_matches(
                         entry->value.pathname_evidence) &&
                     entry->value.count < 2)))
    goto rejected;
  if (pathname_fallback_suffix) {
    if (!classified || entry->value.count <= 16u || pathname_run_start ||
        pathname_fallback_suffix > UINT16_MAX ||
        pathname_run_length > UINT16_MAX ||
        pathname_fallback_suffix + pathname_run_length >= entry->value.count ||
        pathname_match_count || pathname_match_mask ||
        pathname_unmatched_count || pathname_unmatched_mask)
      goto rejected;
    entry->value.pathname_positions_known = true;
    entry->value.pathname_fallback_suffix_len =
        (uint16_t)pathname_fallback_suffix;
    entry->value.pathname_match_run_length = (uint16_t)pathname_run_length;
  } else if (pathname_run_start || pathname_run_length) {
    size_t count = entry->value.count;
    if (!shell_word_has_mixed_pathname_matches(
            entry->value.pathname_evidence) ||
        count <= 16u || !pathname_run_length ||
        pathname_run_start > UINT16_MAX || pathname_run_length > UINT16_MAX ||
        pathname_run_start >= count || pathname_run_length >= count ||
        pathname_run_length > count - pathname_run_start ||
        pathname_match_count || pathname_match_mask ||
        pathname_unmatched_count || pathname_unmatched_mask)
      goto rejected;
    entry->value.pathname_positions_known = true;
    entry->value.pathname_match_run_start = (uint16_t)pathname_run_start;
    entry->value.pathname_match_run_length = (uint16_t)pathname_run_length;
  } else if (classified && pathname_unmatched_count) {
    if (pathname_match_mask || pathname_unmatched_mask ||
        pathname_match_count > UINT16_MAX ||
        pathname_unmatched_count > UINT16_MAX ||
        pathname_unmatched_count + pathname_match_count >= entry->value.count)
      goto rejected;
    entry->value.pathname_match_count = (uint16_t)pathname_match_count;
    entry->value.pathname_unmatched_count = (uint16_t)pathname_unmatched_count;
  } else if (classified) {
    if (entry->value.count < 2 || entry->value.count > 16 ||
        !pathname_unmatched_mask || pathname_match_count)
      goto rejected;
    size_t classified_positions = pathname_match_mask | pathname_unmatched_mask;
    size_t domain = (UINT32_C(1) << entry->value.count) - 1u;
    if ((pathname_match_mask & pathname_unmatched_mask) ||
        (classified_positions & ~domain) || classified_positions == domain)
      goto rejected;
    entry->value.pathname_positions_known = true;
    entry->value.pathname_match_mask = (uint16_t)pathname_match_mask;
    entry->value.pathname_unmatched_mask = (uint16_t)pathname_unmatched_mask;
  } else if (pathname_unmatched_mask || pathname_unmatched_count) {
    goto rejected;
  } else if (pathname_match_count || pathname_match_mask) {
    if (!shell_word_has_mixed_pathname_matches(entry->value.pathname_evidence))
      goto rejected;
    if (pathname_match_mask) {
      if (entry->value.count > 16)
        goto rejected;
      size_t domain = (UINT32_C(1) << entry->value.count) - 1u;
      if ((pathname_match_mask & ~domain) || pathname_match_mask == domain)
        goto rejected;
      uint16_t mask = (uint16_t)pathname_match_mask;
      if (pathname_match_count &&
          pathname_match_count != shell_pathname_mask_count(mask))
        goto rejected;
      entry->value.pathname_positions_known = true;
      entry->value.pathname_match_mask = mask;
    } else {
      if (pathname_match_count > UINT16_MAX ||
          pathname_match_count >= entry->value.count)
        goto rejected;
      entry->value.pathname_match_count = (uint16_t)pathname_match_count;
    }
  }
  if (shell_expand_purpose_is_scalar(request->purpose) &&
      entry->value.count != 1) {
    goto rejected;
  }
  if (request->purpose == SHELL_EXPAND_WORD_CONDITIONAL_ARITHMETIC) {
    shell_arithmetic_scalar_result_t facts = shell_arithmetic_analyze_scalar(
        entry->value.first_length ? entry->value.first : "",
        entry->value.first_length, NULL, NULL);
    if (!facts.result.supported ||
        !shell_arithmetic_analyze(entry->value.first_length ? entry->value.first
                                                            : "",
                                  entry->value.first_length)
             .supported) {
      goto rejected;
    }
  }
  /* The callback provides bytes, not quote provenance. Quote protection
   * belongs to this original source occurrence, not to the result bytes. */
  if (status == SHELL_EXPAND_RESOLVED &&
      request->purpose == SHELL_EXPAND_WORD_ARGUMENT) {
    entry->value.pathname_quote_protected =
        expand_pathname_quotes_cover_word(request->word, request->word_length);
    resource = expand_resource_error();
    if (resource != SHELL_DEP_OK) {
      cache->error = resource;
      goto refused;
    }
  }
  entry->value.resolved = true;
  return &entry->value;

rejected:
  /* Arithmetic payload validation shares the parser's work and traversal
   * resources. Preserve their failure rather than blaming valid payloads. */
  resource = expand_resource_error();
  cache->error = resource != SHELL_DEP_OK ? resource : SHELL_DEP_EEXPAND;
refused:
  /* A refused callback result leaves no entry behind a handle. */
  cache->offsets[offset] = 0;
  cache->count--;
  return NULL;
}
