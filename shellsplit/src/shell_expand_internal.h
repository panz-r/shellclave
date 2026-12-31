#ifndef SHELL_EXPAND_INTERNAL_H
#define SHELL_EXPAND_INTERNAL_H

#include "shell_depgraph.h"
#include "shell_expand.h"

/* Purpose properties belong to the whole-word resolution protocol. Callers
 * supply a declared purpose; graph effects and value interpretation remain
 * with their owners. Keep classification inline in all build profiles. */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((always_inline))
#endif
static inline bool
shell_expand_purpose_is_path(shell_expand_word_purpose_t purpose) {
  return purpose != SHELL_EXPAND_WORD_ARGUMENT &&
         purpose != SHELL_EXPAND_WORD_CONDITIONAL &&
         purpose != SHELL_EXPAND_WORD_CONDITIONAL_ARITHMETIC &&
         purpose != SHELL_EXPAND_WORD_CASE_SUBJECT;
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((always_inline))
#endif
static inline bool
shell_expand_purpose_is_scalar(shell_expand_word_purpose_t purpose) {
  return purpose == SHELL_EXPAND_WORD_CONDITIONAL ||
         purpose == SHELL_EXPAND_WORD_CONDITIONAL_ARITHMETIC ||
         purpose == SHELL_EXPAND_WORD_CASE_SUBJECT;
}

/* Private whole-word resolution bridge. The owner/source are unchanged parser
 * spans. A resolved value was canonically validated by the application-facing
 * boundary; graph leaves consume these prechecked bytes without decoding them
 * as shell source. Prepared metadata stays immutable through construction;
 * payloads remain valid for the lifetime of the output graph. Request objects
 * and their borrowed CWD strings are callback-scoped; source spans retain the
 * source lifetime. NULL resolver disables resolution. Callback failure returns
 * NULL. */
typedef struct {
  const char *word;
  size_t word_length;
  const char *owner;
  size_t owner_length;
  const char *cwd;
  bool cwd_known, cwd_absolute;
  shell_expand_word_purpose_t purpose;
  bool eligible;
} shell_dep_expand_request_t;

enum {
  SHELL_WORD_PATHNAME_UNCLASSIFIED,
  SHELL_WORD_PATHNAME_MATCHED,
  SHELL_WORD_PATHNAME_UNMATCHED,
  SHELL_WORD_PATHNAME_MIXED,
  SHELL_WORD_PATHNAME_MATCHES_WITH_LITERALS,
  SHELL_WORD_PATHNAME_CLASSIFIED_FALLBACKS,
  SHELL_WORD_PATHNAME_LITERAL_FIELDS,
  SHELL_WORD_PATHNAME_ERASED,
};

typedef struct {
  const char *netargv;
  size_t length, count, display_length;
  const char *first;
  size_t first_length;
  /* Pack flags and the abstract kind together so adding an exact fallback
   * mask does not grow every cached word. */
  uint16_t resolved : 1;
  uint16_t dynamic : 1;
  /* Set by bounded-loop binding decoding; not a callback-resolution fact. */
  uint16_t loop_plain : 1;
  /* A lowered single-field value is classified during display measurement. */
  uint16_t loop_path_known : 1;
  uint16_t loop_path : 1;
  /* Owned scalar snapshot with reserved, not yet published argv framing.
   * The payload is immutable; only the unused frame bytes may be written. */
  uint16_t loop_frame_reserved : 1;
  /* All source expansion fragments are protected by quotes, and the
   * remaining source bytes are inert in argument position. Its resolved
   * fields cannot be results of outer pathname expansion. */
  uint16_t pathname_quote_protected : 1;
  /* A certificate from the resolver of this exact word occurrence. */
  uint16_t pathname_evidence : 3;
  uint16_t pathname_positions_known : 1;
  /* Private SAIR one-field abstract value. Zero for all concrete/resolver
   * values. If nonzero, resolved is false and byte spans are NULL/zero. */
  uint16_t abstract_kind : 5;
  /* Exact composition fragment bits; not a property of the payload.
   * Raw payload aliases must not copy this occurrence-local certificate. */
  uint16_t retained_fragments;
  /* Optional occurrence-local detail for certified mixed evidence. */
  union {
    uint16_t pathname_match_count;
    uint16_t pathname_match_mask;       /* Exact positions; count <= 16. */
    uint16_t pathname_match_run_length; /* Exact positions; count > 16. */
  };
  /* Optional occurrence-local detail for fallback/literal classification. */
  union {
    uint16_t pathname_unmatched_count;
    uint16_t pathname_unmatched_mask;      /* Exact positions; count <= 16. */
    uint16_t pathname_match_run_start;     /* Wide two-class positions. */
    uint16_t pathname_fallback_suffix_len; /* Wide three-class positions. */
  };
} shell_dep_word_value_t;

#ifdef __cplusplus
static_assert(SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES < (1u << 5),
              "whole-word abstract kind fits its packed field");
static_assert(SHELL_WORD_PATHNAME_ERASED < (1u << 3),
              "pathname evidence fits its packed field");
#else
_Static_assert(SHELL_DEP_SCALAR_NONEMPTY_EXCLUDES < (1u << 5),
               "whole-word abstract kind fits its packed field");
_Static_assert(SHELL_WORD_PATHNAME_ERASED < (1u << 3),
               "pathname evidence fits its packed field");
#endif

static inline unsigned shell_pathname_mask_count(uint16_t mask) {
  unsigned count = 0;
  while (mask) {
    ++count;
    mask &= (uint16_t)(mask - 1u);
  }
  return count;
}

static inline bool shell_word_has_mixed_pathname_matches(unsigned evidence) {
  return evidence == SHELL_WORD_PATHNAME_MIXED ||
         evidence == SHELL_WORD_PATHNAME_MATCHES_WITH_LITERALS;
}

/* Count certified positions in this in-bounds field window. Caller
 * supplies a resolved value with pathname_positions_known. */
static inline SHELL_NONNULL(1) size_t
    shell_word_pathname_positions(const shell_dep_word_value_t *value,
                                  size_t offset, size_t count, bool fallbacks) {
  size_t matches;
  if (value->count <= 16u) {
    unsigned window = ((UINT32_C(1) << count) - 1u) << offset;
    unsigned classified =
        fallbacks && value->pathname_evidence ==
                         SHELL_WORD_PATHNAME_CLASSIFIED_FALLBACKS
            ? value->pathname_unmatched_mask
            : value->pathname_match_mask;
    matches = shell_pathname_mask_count((uint16_t)(classified & window));
    if (fallbacks &&
        value->pathname_evidence == SHELL_WORD_PATHNAME_CLASSIFIED_FALLBACKS)
      return matches;
  } else if (value->pathname_evidence ==
             SHELL_WORD_PATHNAME_CLASSIFIED_FALLBACKS) {
    if (fallbacks) {
      size_t start = value->count - value->pathname_fallback_suffix_len;
      size_t first = offset > start ? offset : start;
      return offset + count > first ? offset + count - first : 0u;
    }
    size_t end = value->pathname_match_run_length;
    end = end < offset + count ? end : offset + count;
    return end > offset ? end - offset : 0u;
  } else {
    size_t start = value->pathname_match_run_start;
    size_t end = start + value->pathname_match_run_length;
    start = start > offset ? start : offset;
    end = end < offset + count ? end : offset + count;
    matches = end > start ? end - start : 0u;
  }
  return !fallbacks ? matches
         : value->pathname_evidence == SHELL_WORD_PATHNAME_MIXED
             ? count - matches
             : 0u;
}

/* Zero means the mixed outcome has no certified precise count. */
static inline SHELL_NONNULL(1) size_t
    shell_word_mixed_match_count(const shell_dep_word_value_t *value) {
  return value->pathname_positions_known
             ? shell_word_pathname_positions(value, 0, value->count, false)
             : value->pathname_match_count;
}

/* Exact for a validated mixed fallback/literal certificate. */
static inline SHELL_NONNULL(1) size_t
    shell_word_classified_fallback_count(const shell_dep_word_value_t *value) {
  return value->pathname_positions_known
             ? shell_word_pathname_positions(value, 0, value->count, true)
             : value->pathname_unmatched_count;
}

static inline bool shell_expand_display_byte_plain(unsigned char byte) {
  return byte >= 0x20 && byte <= 0x7e && byte != '\\';
}

typedef const shell_dep_word_value_t *(*shell_dep_expand_fn)(
    const shell_dep_expand_request_t *request, void *context)SHELL_NONNULL(1);

typedef struct {
  shell_dep_expand_fn expand;
  void *context;
  /* Only a certified reached source lowering supplies this exact integer.
   * Ordinary unresolved arithmetic retains its original refusal. */
  bool (*arithmetic)(const char *source, size_t length, int64_t *value,
                     void *context);
} shell_dep_word_resolver_t;

typedef struct {
  shell_dep_word_value_t value;
} shell_expand_entry_t;

typedef struct {
  shell_expand_word_netargv_fn expand;
  void *context;
  bool measure_display;
  const char *source;
  size_t length, count, capacity;
  size_t payload_bytes;
  uint32_t *offsets;
  uint8_t *unresolved_paths;
  shell_expand_entry_t *entries;
  shell_dep_error_t error;
} shell_expand_cache_t;

bool shell_expand_cache_size(size_t length, size_t *size) SHELL_NONNULL(2);
/* source/length passed the source and arithmetic sizing boundaries. Workspace
 * is aligned and its readable/writable span has workspace_size bytes. This
 * partition checks remaining capacity; it does not repeat caller span or
 * source-correspondence checks. NULL expand disables application resolution.
 * context is optional. measure_display enables escaped diagnostic sizing in
 * the same framing pass, without imposing that byte scan on graph-only use. */
bool shell_expand_cache_init(shell_expand_word_netargv_fn expand, void *context,
                             const char *source, size_t length,
                             bool measure_display, void *workspace,
                             size_t workspace_size, shell_expand_cache_t *cache,
                             void **resolver_workspace,
                             size_t *resolver_workspace_size)
    SHELL_NONNULL(3, 6, 8, 9, 10);
/* Lookup/resolution require a successfully initialized cache and a word within
 * its unchanged source. entries and offsets reference its live workspace;
 * count <= capacity, and every nonzero offset handle is in [1, count] and
 * identifies an initialized entry. Zero is the sole cache-miss sentinel.
 * Resolution failure is sticky until the cache is initialized again. */
const shell_dep_word_value_t *
shell_expand_lookup(const shell_expand_cache_t *cache, const char *word)
    SHELL_NONNULL(1, 2);
const shell_dep_word_value_t *
shell_expand_resolve(const shell_dep_expand_request_t *request, void *context)
    SHELL_NONNULL(1, 2);
#endif
