#ifndef SHELL_WORD_INTERNAL_H
#define SHELL_WORD_INTERNAL_H

#include "shell_ascii.h"
#include "shell_depgraph.h"
#include "shell_processor.h"
#include "shell_source_runtime_internal.h"

/* Map the shared source-operation resource result (OK, ENOMEM, ETRUNC)
 * to the processor/word-decoder result domain. */
static inline shell_process_status_t
shell_process_resource_status(shell_error_t resource) {
  return resource == SHELL_ENOMEM   ? SHELL_PROCESS_ENOMEM
         : resource == SHELL_ETRUNC ? SHELL_PROCESS_EOUTPUT_LIMIT
                                    : SHELL_PROCESS_OK;
}

/* A completed processor phase must not hide an operation resource failure. */
static inline shell_process_status_t
process_complete_status(shell_process_status_t status) {
  shell_process_status_t resource =
      shell_process_resource_status(shell_source_resource_error());
  return status == SHELL_PROCESS_ENOMEM || resource == SHELL_PROCESS_OK
             ? status
             : resource;
}

/* ASCII scalar identifiers and static conditional-word spellings. */
static inline SHELL_NONNULL(1) bool shell_word_scalar_name(const char *name,
                                                           size_t length) {
  if (shell_source_resource_error() != SHELL_OK || !length ||
      !shell_source_work_charge(1) ||
      !(shell_ascii_alpha((unsigned char)name[0]) || name[0] == '_'))
    return false;
  for (size_t i = 1; i < length; ++i)
    if (!shell_source_work_charge(1) ||
        !(shell_ascii_alnum((unsigned char)name[i]) || name[i] == '_'))
      return false;
  return true;
}
/* Classify the decoded, expansion-free operand of a name query. A decimal
 * spelling is distinct from a scalar identifier; it never names an ENV doc.
 * Do not interpret array subscripts, arithmetic or dynamic names here. */
typedef enum {
  SHELL_WORD_NAME_INVALID,
  SHELL_WORD_NAME_SCALAR,
  SHELL_WORD_NAME_POSITIONAL,
} shell_word_name_kind_t;
shell_word_name_kind_t shell_word_static_name_kind(const char *word,
                                                   size_t length)
    SHELL_NONNULL(1);

/* Semantic word-value operations are declared below; scalar-name validation
 * above stays inline. Decoding loops belong to shell_word_decode_internal.h;
 * direct canonical emitters include that header, while callers of these
 * operations need only this interface. */

/* Literal shell-word projection for semantic consumers: ANSI-C NUL truncates
 * only its fragment, and later fragments resume. Dynamic expansions remain
 * unevaluated, but quote and escape processing can change their spelling:
 * ${v:-$'a\0b'} projects to ${v:-a}. Exact-source consumers and expansion
 * callbacks use retained source spans; callers establish staticness separately.
 * Source is an immutable isolated word; outputs are distinct writable storage.
 * Visitor/context have the public decoded-word callback contract. A NULL
 * visitor measures. The writer checks capacity during one forward fill;
 * failures leave written zero and may modify destination bytes. Callers own
 * unpublished output storage and discard it on failure. Standalone
 * public byte decoders deliberately preserve their separate binary semantics.
 */
shell_process_status_t shell_process_visit_word_value(
    const char *text, size_t length, shell_decoded_word_visitor_t visitor,
    void *context, size_t *decoded_length) SHELL_NONNULL(1, 5);
shell_process_status_t shell_process_measure_word_value(const char *text,
                                                        size_t length,
                                                        size_t *decoded_length)
    SHELL_NONNULL(1, 3);
shell_process_status_t
shell_process_write_word_value(const char *text, size_t length,
                               char *destination, size_t destination_size,
                               size_t *written) SHELL_NONNULL(1, 3, 5);

/* Internal graph callers already own source scratch; their visitors are
 * implementation callbacks rather than application reentry boundaries. */
bool shell_word_visit_static_value(const char *text, size_t length,
                                   shell_decoded_word_visitor_t visitor,
                                   void *context, size_t *decoded_length)
    SHELL_NONNULL(1, 5);

/* Validate and visit one isolated static argv field. Argument-context tilde
 * syntax is dynamic, an elided word is not a field, and a quoted empty word
 * is one field. Visitor and lifetime rules are those of
 * shell_visit_static_word. */
bool shell_word_visit_static_argument(const char *text, size_t length,
                                      shell_decoded_word_visitor_t visitor,
                                      void *context, size_t *decoded_length)
    SHELL_NONNULL(1, 5);

/* Copy the complete certified ordinary static field using the same
 * bounded visitor; failure does not publish written. */
bool shell_word_write_static_argument(const char *text, size_t length,
                                      char *destination, size_t capacity,
                                      size_t *written) SHELL_NONNULL(1, 3, 5);

/* Decode one complete contiguous one-byte parameter spelling ($x or
 * ${x}) of a name in the supplied NUL-terminated alphabet. Zero is none.
 * With quoted=true, require one surrounding double-quote pair; otherwise
 * the supplied span is the unquoted fragment. This is source syntax only. */
unsigned char shell_word_special_reference(const char *text, size_t length,
                                           const char *names, bool quoted)
    SHELL_NONNULL(1, 3);

/* A passive expansion eligible for unquoted field projection. This is
 * source admission only, not a proof of count or pathname behavior. */
bool shell_word_bare_split_reference(const char *text, size_t length)
    SHELL_NONNULL(1);
bool shell_word_bare_positional_reference(const char *text, size_t length,
                                          unsigned *index) SHELL_NONNULL(1, 3);

/* An isolated assignment-context scalar is a data read, not a named
 * variable source. Index zero is the count request, never Bash $0. */
bool shell_word_positional_assignment_reference(const char *text, size_t length,
                                                unsigned *index)
    SHELL_NONNULL(1, 3);
bool shell_word_positional_length_reference(const char *text, size_t length,
                                            unsigned *index)
    SHELL_NONNULL(1, 3);

/* A single whole quoted decimal positional reference, excluding $0 and
 * indices beyond the bounded graph's possible argument count. Leading zeroes
 * in a braced number do not change the decimal index. */
bool shell_word_quoted_positional_reference(const char *text, size_t length,
                                            unsigned *index)
    SHELL_NONNULL(1, 3);

/* A bounded contiguous parameter slice of the actual positional list. */
typedef struct {
  size_t offset, limit;
  bool bounded, negative, joined;
} shell_word_positional_slice_t;
bool shell_word_quoted_positional_slice(const char *text, size_t length,
                                        shell_word_positional_slice_t *out)
    SHELL_NONNULL(1, 3);

/* Select an exact frame-relative interval. Offset zero and the exact
 * negative offset naming $0 cannot invent the independent script name. */
bool shell_word_positional_exact_slice(shell_word_positional_slice_t slice,
                                       size_t count, size_t *start,
                                       size_t *selected) SHELL_NONNULL(3, 4);

/* One protected positional list with exact inert literal affixes. A
 * vector's first and last actual fields own the surrounding bytes. */
enum { SHELL_POSITIONAL_AFFIX_BYTES = 256u };
typedef struct {
  char prefix[SHELL_POSITIONAL_AFFIX_BYTES],
      suffix[SHELL_POSITIONAL_AFFIX_BYTES];
  size_t prefix_length, suffix_length;
} shell_word_positional_affix_t;
/* A contiguous composition of two or more whole quoted positional vectors.
 * Their boundary fields concatenate; an empty current vector contributes no
 * fields at all. No unquoted or intervening scalar syntax is admitted. */
bool shell_word_repeated_positional_vectors(const char *text, size_t length,
                                            unsigned *count)
    SHELL_NONNULL(1, 3);

bool shell_word_positional_affixes(const char *text, size_t length,
                                   shell_word_positional_affix_t *out)
    SHELL_NONNULL(1, 3);

/* Exact first IFS character for a quoted positional join. An empty
 * assigned IFS has width zero; unset/default is selected by the caller.
 * A high-byte separator must use the proved character mode, never the
 * host locale. Malformed UTF-8 or conflicting modes remain unproved. */
bool shell_word_positional_join_width(const char *ifs, size_t length,
                                      shell_dep_entry_character_mode_t mode,
                                      size_t *width) SHELL_NONNULL(1, 4);

/* A whole bare or double-quoted word whose only fragment is a command
 * substitution or arithmetic expansion. Inactive quotes, conditional
 * parameter alternatives and composed fragments are not evidence. This
 * checks source grammar, not execution or the expanded value. */
bool shell_word_whole_computed_argument(const char *text, size_t length)
    SHELL_NONNULL(1);

/* Canonical literal assignment RHS, shared by explicit prefixes and
 * the inherited environment solver. May read a NULL value only when
 * length is zero. Refuses dynamic or unsupported assignment contexts. */
bool shell_word_write_assignment_literal(const char *value, size_t length,
                                         char *destination, size_t capacity,
                                         size_t *written) SHELL_NONNULL(3, 5);

/* Split an unquoted scalar using IFS in the selected character mode.
 * Discard all visited fields on failure, including when a field may
 * require pathname expansion. */
typedef bool (*shell_word_split_field_fn)(const char *bytes, size_t length,
                                          void *context);
bool shell_word_split_scalar_fields(const char *bytes, size_t length,
                                    const char *ifs, size_t ifs_length,
                                    shell_dep_entry_character_mode_t mode,
                                    shell_word_split_field_fn visit,
                                    void *context) SHELL_NONNULL(1, 3, 6);
bool shell_word_bare_plain_scalar_parameter(const char *text, size_t length,
                                            const char **name, size_t *width)
    SHELL_NONNULL(1, 3, 4);

/* Exactly one unquoted ordinary named parameter spelling; no field-count
 * proof is supplied. Borrow name bytes from text, like the quoted helper. */
bool shell_word_bare_named_parameter(const char *text, size_t length,
                                     const char **name, size_t *name_length)
    SHELL_NONNULL(1, 3, 4);

/* Exact bare capture spelling for a context that guarantees a scalar
 * expansion, such as a sole ordinary assignment RHS. Not an argv form. */
bool shell_word_bare_match_reference(const char *text, size_t length,
                                     unsigned *slot) SHELL_NONNULL(1, 3);

/* Exact isolated double-quoted Bash match-register slot 0 or 1. No
 * computed subscript, default expression, or concatenated word is admitted. */
bool shell_word_quoted_match_reference(const char *text, size_t length,
                                       unsigned *slot) SHELL_NONNULL(1, 3);

/* Match one isolated double-quoted word composed only of an ordinary named
 * scalar reference. On success borrow the contiguous name from text. Does
 * not resolve the binding or accept positional/special names, operators,
 * unquoted splitting, or a mixture of word fragments. */
bool shell_word_quoted_named_parameter(const char *text, size_t length,
                                       const char **name, size_t *name_length)
    SHELL_NONNULL(1, 3, 4);

enum { SHELL_WORD_REFERENCE_SLOTS = 8 };
typedef struct {
  uint16_t offset, length;
} shell_word_reference_span_t;
typedef struct {
  shell_word_reference_span_t spans[SHELL_WORD_REFERENCE_SLOTS];
  uint8_t count;
} shell_word_reference_set_t;
typedef enum {
  SHELL_WORD_REFERENCES_UNPROVED,
  SHELL_WORD_REFERENCES_COMPLETE,
  SHELL_WORD_REFERENCES_OVERFLOW,
} shell_word_references_status_t;

/* Same origin alphabet as above. The parser word is at most UINT16_MAX
 * bytes long. Collect distinct names as offsets into that word, in
 * first-occurrence order. Out may be read only on COMPLETE. OVERFLOW
 * means the word passed the grammar but the bounded summary did not fit. */
shell_word_references_status_t
shell_word_collect_quoted_references(const char *text, size_t length,
                                     shell_word_reference_set_t *out)
    SHELL_NONNULL(1, 3);

/* Read incidence for complete passive quote-protected argv fields.
 * Includes admitted transforms whose data contributions require actual
 * values; it does not itself certify raw byte provenance. */
shell_word_references_status_t
shell_word_collect_passive_quoted_read_references(
    const char *text, size_t length, shell_word_reference_set_t *out)
    SHELL_NONNULL(1, 3);

/* Plain assignment concatenation: symbolic data incidence without actual
 * byte knowledge. Excludes transforms that might select literal data. */
shell_word_references_status_t
shell_word_collect_assignment_copy_references(const char *text, size_t length,
                                              shell_word_reference_set_t *out)
    SHELL_NONNULL(1, 3);

typedef void (*shell_word_named_reference_visitor_t)(const char *name,
                                                     size_t length,
                                                     void *context);
/* Produce borrowed ordinary scalar name spans in fragment order. Repeated
 * references are preserved. Visitor output is provisional until the whole
 * isolated word passes; false invalidates all its output. No re-expansion
 * or runtime value is needed. Context is passed through unchanged. */
bool shell_word_visit_quoted_references(
    const char *text, size_t length,
    shell_word_named_reference_visitor_t visitor, void *context)
    SHELL_NONNULL(1, 3);

/* Recognize the passive one-field source shape independently of any
 * particular observed bytes. Exactly one quoted ordinary scalar and at
 * least one decoded literal affix; no dynamic operators or splitting. */
bool shell_word_quoted_scalar_affix_name(const char *text, size_t length,
                                         const char **name, size_t *width)
    SHELL_NONNULL(1, 3, 4);

/* Invert a single quote-protected ordinary scalar embedded in fixed word
 * affixes against an already observed exact field. At least one literal
 * affix and a nonempty middle must remain. Borrow the name from source and
 * value from the observed span. Multiple reads, transforms, splitting and
 * unmatched affixes are not an invertible certificate. Outputs unchanged
 * on false; the caller separately proves the relevant equality route. */
bool shell_word_inverse_quoted_scalar_affix(
    const char *text, size_t length, const char *observed,
    size_t observed_length, const char **name, size_t *name_length,
    const char **value, size_t *value_length) SHELL_NONNULL(1, 3, 5, 6, 7, 8);

/* A completely admitted one-scalar field cannot equal the supplied
 * literal because its fixed affixes disagree. Failure to classify the
 * source or a compatible (including empty) middle is not an exclusion. */
bool shell_word_quoted_scalar_affix_cannot_equal(const char *text,
                                                 size_t length,
                                                 const char *observed,
                                                 size_t observed_length)
    SHELL_NONNULL(1, 3);

typedef bool (*shell_word_scalar_lookup_fn)(const char *name, size_t length,
                                            const char **value,
                                            size_t *value_length,
                                            void *context);

/* A proved unset ordinary binding is not an unknown value and not a
 * proved set empty value. Exact selectors can distinguish the three. */
typedef enum {
  SHELL_WORD_SCALAR_UNKNOWN,
  SHELL_WORD_SCALAR_UNSET,
  SHELL_WORD_SCALAR_EMPTY_OR_UNSET, /* nullish, ordinary set state unknown */
  SHELL_WORD_SCALAR_SET,
  SHELL_WORD_SCALAR_SET_BYTE_COUNT, /* nonempty exact byte count; value is NULL
                                     */
  SHELL_WORD_SCALAR_SET_NONEMPTY,   /* proved nonempty, unknown bytes */
  SHELL_WORD_SCALAR_SET_OPAQUE,     /* proved binding, not proved bytes */
} shell_word_scalar_binding_t;
typedef shell_word_scalar_binding_t (*shell_word_scalar_binding_lookup_fn)(
    const char *name, size_t length, const char **value, size_t *value_length,
    void *context);
bool shell_word_write_bound_binding_value(
    const char *text, size_t length, shell_word_scalar_binding_lookup_fn lookup,
    void *context, shell_dep_entry_character_mode_t characters, bool assignment,
    char *destination, size_t capacity, size_t *written)
    SHELL_NONNULL(1, 3, 7, 9);
shell_word_references_status_t shell_word_collect_bound_binding_references(
    const char *text, size_t length, shell_word_scalar_binding_lookup_fn lookup,
    void *context, shell_dep_entry_character_mode_t characters, bool assignment,
    char *scratch, size_t capacity, size_t *written,
    shell_word_reference_set_t *out) SHELL_NONNULL(1, 3, 7, 9, 10);

/* The selected raw store/invocation has completed its passive expansion.
 * A proved unset ordinary plain parameter then contributes empty bytes
 * rather than an unset destination. Do not use this proof for an attempted
 * expansion that may abort under nounset. */
bool shell_word_write_completed_binding_value(
    const char *text, size_t length, shell_word_scalar_binding_lookup_fn lookup,
    void *context, shell_dep_entry_character_mode_t characters, bool assignment,
    char *destination, size_t capacity, size_t *written)
    SHELL_NONNULL(1, 3, 7, 9);
/* The positional lookup is a separately proved frame query. Index zero
 * requests the current count, not the script's $0. Presence and absence
 * are separate from exact bytes; plain reads still need a present value. No $@
 * list composition, unquoted splitting, or new ordinary-variable provenance is
 * implied. */
enum {
  SHELL_WORD_POSITIONAL_JOINED_REQUEST = SHELL_DEP_MAX_TOKENS + 1u,
  /* $@ in a scalar assignment, not a quoted argv vector. Bash joins with
   * one literal ASCII space irrespective of the selected IFS. */
  SHELL_WORD_POSITIONAL_ASSIGNMENT_AT_REQUEST
};
typedef shell_word_scalar_binding_t (*shell_word_positional_lookup_fn)(
    unsigned index, const char **value, size_t *length, void *context);
shell_word_references_status_t
shell_word_collect_completed_positional_references(
    const char *text, size_t length, shell_word_scalar_binding_lookup_fn lookup,
    shell_word_positional_lookup_fn positional, void *context,
    shell_dep_entry_character_mode_t characters, bool assignment, char *scratch,
    size_t capacity, size_t *written, shell_word_reference_set_t *out)
    SHELL_NONNULL(1, 3, 4, 8, 10, 11);
bool shell_word_write_completed_positional_value(
    const char *text, size_t length, shell_word_scalar_binding_lookup_fn lookup,
    shell_word_positional_lookup_fn positional, void *context,
    shell_dep_entry_character_mode_t characters, char *destination,
    size_t capacity, size_t *written) SHELL_NONNULL(1, 3, 4, 7, 9);

/* Measure a completed positional composition without an actual byte
 * representative when the selected fields have common extents. */
typedef void (*shell_word_positional_reference_visitor_t)(unsigned index,
                                                          void *context);
/* Visit only references in a certified passive one-field positional word.
 * Ordinary and indexed references remain different kinds of evidence. */
bool shell_word_visit_passive_positional_references(
    const char *text, size_t length, shell_word_named_reference_visitor_t named,
    shell_word_positional_reference_visitor_t positional, void *context)
    SHELL_NONNULL(1, 3, 4);

bool shell_word_measure_completed_positional_value(
    const char *text, size_t length, shell_word_scalar_binding_lookup_fn lookup,
    shell_word_positional_lookup_fn positional, void *context,
    shell_dep_entry_character_mode_t characters, bool assignment,
    size_t *written) SHELL_NONNULL(1, 3, 4, 8);

/* Measure the exact byte count of the same completed passive word. The
 * count-only lane never returns synthetic bytes or data provenance. */
bool shell_word_measure_completed_binding_value(
    const char *text, size_t length, shell_word_scalar_binding_lookup_fn lookup,
    void *context, shell_dep_entry_character_mode_t characters, bool assignment,
    size_t *written) SHELL_NONNULL(1, 3, 7);
/* Leading source-literal bytes of a certified passive one-field word.
 * Stops at the first expansion, never crosses opaque data to find a prefix. */
bool shell_word_passive_literal_prefix(const char *text, size_t length,
                                       char *destination, size_t capacity,
                                       size_t *written) SHELL_NONNULL(1, 3, 5);
/* Bounded final source-literal bytes after the last passive expansion.
 * Returns a suffix of the actual field, never an invented capture. */
bool shell_word_passive_literal_suffix(const char *text, size_t length,
                                       char *destination, size_t capacity,
                                       size_t *written) SHELL_NONNULL(1, 3, 5);

shell_word_references_status_t shell_word_collect_completed_binding_references(
    const char *text, size_t length, shell_word_scalar_binding_lookup_fn lookup,
    void *context, shell_dep_entry_character_mode_t characters, bool assignment,
    char *scratch, size_t capacity, size_t *written,
    shell_word_reference_set_t *out) SHELL_NONNULL(1, 3, 7, 9, 10);

/* Only passive protected scalar fragments, including indexed positions and
 * count/join requests. Never recognizes a multi-field positional list. */
bool shell_word_passive_quoted_positional_argument(const char *text,
                                                   size_t length)
    SHELL_NONNULL(1);

/* Certify a single passive ordinary scalar field without knowing its
 * bytes. Only quote-protected reads, pure bounded transforms without
 * parameter/negative-length errors, and total constant arithmetic qualify.
 * No unquoted splitting, active pathname generation or shell-state writes. */
bool shell_word_passive_quoted_scalar_argument(const char *text, size_t length)
    SHELL_NONNULL(1);

/* Materialize one ordinary argv field whose dynamic fragments are all
 * directly quoted named scalars or admitted literal default/alternate
 * selections from known set scalars, bounded transforms and pure constant
 * arithmetic. The existing word walker supplies
 * literal decoded bytes and rejects active glob, brace, tilde, unquoted
 * expansion and command substitution. Character counts and constant-index
 * substrings use the same fixed entry character mode as the shared predicate
 * analysis. The callback provides actual value bytes, never source syntax;
 * repeated fragments are concatenated in order. False leaves destination
 * scratch unpublished and sets no length. */
bool shell_word_write_bound_quoted_argument(
    const char *text, size_t length, shell_word_scalar_lookup_fn lookup,
    void *context, shell_dep_entry_character_mode_t characters,
    char *destination, size_t capacity, size_t *written)
    SHELL_NONNULL(1, 3, 6, 8);

/* Certify an ordinary assignment RHS containing only passive scalar
 * fragments, without observing its actual value. */
bool shell_word_passive_positional_assignment_value(const char *text,
                                                    size_t length)
    SHELL_NONNULL(1);
bool shell_word_passive_assignment_value(const char *text, size_t length)
    SHELL_NONNULL(1);
/* An ordinary completed passive assignment has at least one literal
 * scalar byte, regardless of the opaque values of its other fragments. */
bool shell_word_assignment_has_literal_byte(const char *text, size_t length)
    SHELL_NONNULL(1);

/* Read incidence, not byte contribution: a supported transform may
 * test a name without emitting any of its stored bytes. Partial visitor
 * output is not evidence unless the complete assignment is certified. */
bool shell_word_visit_assignment_references(
    const char *text, size_t length, shell_word_named_reference_visitor_t visit,
    void *context) SHELL_NONNULL(1, 3);
bool shell_word_assignment_uses_scalar(const char *text, size_t length,
                                       const char *name, size_t name_length)
    SHELL_NONNULL(1, 3);

/* Assignment context adds bare named reference fragments to the same
 * bounded scalar composer, without argv splitting. Complex transforms
 * remain in the explicitly quote-protected subset. Tilde and process
 * substitution remain excluded; the caller owns the assignment shape. */
bool shell_word_write_bound_assignment_value(
    const char *text, size_t length, shell_word_scalar_lookup_fn lookup,
    void *context, shell_dep_entry_character_mode_t characters,
    char *destination, size_t capacity, size_t *written)
    SHELL_NONNULL(1, 3, 6, 8);

/* Collect names whose values contribute bytes to an exactly materialized
 * quoted field. A literal fallback, erased slice or length observation does
 * not establish such an origin. This is not a proof of independence. The
 * original source is at most UINT16_MAX bytes; scratch follows the exact
 * scalar word writer's nonoverlapping output contract. */
shell_word_references_status_t shell_word_collect_bound_quoted_references(
    const char *text, size_t length, shell_word_scalar_lookup_fn lookup,
    void *context, shell_dep_entry_character_mode_t characters, char *scratch,
    size_t capacity, size_t *written, shell_word_reference_set_t *out)
    SHELL_NONNULL(1, 3, 6, 8, 9);

/* Assignment form of the same selected-byte proof. The emitted bytes and
 * contributor spans come from a single complete render; overflow preserves
 * bytes but cannot certify a complete contributor set. */
shell_word_references_status_t shell_word_collect_bound_assignment_references(
    const char *text, size_t length, shell_word_scalar_lookup_fn lookup,
    void *context, shell_dep_entry_character_mode_t characters, char *scratch,
    size_t capacity, size_t *written, shell_word_reference_set_t *out)
    SHELL_NONNULL(1, 3, 6, 8, 9);

/* Does an isolated parser argument contain a directly quoted reference
 * to the supplied ordinary scalar name? Literal affixes and concatenated
 * quotes can surround it. Every dynamic fragment must be an ordinary
 * double-quoted named reference. No-match does not prove independence.
 * Text and name are immutable spans; no binding or value is evaluated. */
bool shell_word_quoted_scalar_uses(const char *text, size_t length,
                                   const char *name, size_t name_length)
    SHELL_NONNULL(1, 3);

#endif
