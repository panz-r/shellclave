#ifndef SHELLTYPE_METADATA_H
#define SHELLTYPE_METADATA_H

#include "shelltype.h"

#include "shell_ascii.h"
#include <stddef.h>
#include <string.h>

/* Closed metadata vocabulary for parametrized policy transitions. Metadata is
 * deliberately not part of st_token_type_t: joins and compatibility operate
 * on the base type only. Concrete token bytes are never stored as metadata. */
typedef enum {
  ST_META_NONE = 0,
  ST_META_SIZE_K,
  ST_META_SIZE_M,
  ST_META_SIZE_G,
  ST_META_SIZE_T,
  ST_META_SIZE_KI,
  ST_META_SIZE_MI,
  ST_META_SIZE_GI,
  ST_META_SIZE_TI,
  ST_META_SIZE_KB,
  ST_META_SIZE_MB,
  ST_META_SIZE_GB,
  ST_META_SIZE_TB,
  ST_META_SIZE_B,
  ST_META_SIZE_BYTES,
  ST_META_SIZE_KIB,
  ST_META_SIZE_MIB,
  ST_META_SIZE_GIB,
  ST_META_SIZE_TIB,
  ST_META_UUID_V4,
  ST_META_UUID_V5,
  ST_META_SEMVER_MAJOR,
  ST_META_SEMVER_MINOR,
  ST_META_SEMVER_PATCH,
  ST_META_SEMVER_ANY,
  ST_META_TIMESTAMP_DATE,
  ST_META_TIMESTAMP_TIME,
  ST_META_TIMESTAMP_DATETIME,
  ST_META_SHA_SHORT,
  ST_META_SHA_40,
  ST_META_SHA_64,
  ST_META_FINGERPRINT_SHA256,
  ST_META_FINGERPRINT_MD5,
  ST_META_DURATION_NS,
  ST_META_DURATION_US,
  ST_META_DURATION_MS,
  ST_META_DURATION_S,
  ST_META_DURATION_M,
  ST_META_DURATION_H,
  ST_META_DURATION_D,
  ST_META_DURATION_W,
  ST_META_RANGE_STEP,
  ST_META_PERM_BITS,
} st_metadata_id_t;

typedef struct {
  st_metadata_id_t id;
  st_token_type_t type;
  const char *name;
  const char *alias;
} st_metadata_entry_t;

static const st_metadata_entry_t st_metadata_entries[] = {
    {ST_META_SIZE_K, ST_TYPE_SIZE, "K", NULL},
    {ST_META_SIZE_M, ST_TYPE_SIZE, "M", NULL},
    {ST_META_SIZE_G, ST_TYPE_SIZE, "G", NULL},
    {ST_META_SIZE_T, ST_TYPE_SIZE, "T", NULL},
    {ST_META_SIZE_KI, ST_TYPE_SIZE, "Ki", NULL},
    {ST_META_SIZE_MI, ST_TYPE_SIZE, "Mi", NULL},
    {ST_META_SIZE_GI, ST_TYPE_SIZE, "Gi", NULL},
    {ST_META_SIZE_TI, ST_TYPE_SIZE, "Ti", NULL},
    {ST_META_SIZE_KB, ST_TYPE_SIZE, "KB", NULL},
    {ST_META_SIZE_MB, ST_TYPE_SIZE, "MB", NULL},
    {ST_META_SIZE_GB, ST_TYPE_SIZE, "GB", NULL},
    {ST_META_SIZE_TB, ST_TYPE_SIZE, "TB", NULL},
    {ST_META_SIZE_B, ST_TYPE_SIZE, "B", "b"},
    {ST_META_SIZE_BYTES, ST_TYPE_SIZE, "bytes", NULL},
    {ST_META_SIZE_KIB, ST_TYPE_SIZE, "KiB", NULL},
    {ST_META_SIZE_MIB, ST_TYPE_SIZE, "MiB", NULL},
    {ST_META_SIZE_GIB, ST_TYPE_SIZE, "GiB", NULL},
    {ST_META_SIZE_TIB, ST_TYPE_SIZE, "TiB", NULL},
    {ST_META_UUID_V4, ST_TYPE_UUID, "v4", "4"},
    {ST_META_UUID_V5, ST_TYPE_UUID, "v5", "5"},
    {ST_META_SEMVER_MAJOR, ST_TYPE_SEMVER, "major", NULL},
    {ST_META_SEMVER_MINOR, ST_TYPE_SEMVER, "minor", NULL},
    {ST_META_SEMVER_PATCH, ST_TYPE_SEMVER, "patch", NULL},
    {ST_META_SEMVER_ANY, ST_TYPE_SEMVER, "*", NULL},
    {ST_META_TIMESTAMP_DATE, ST_TYPE_TIMESTAMP, "date", NULL},
    {ST_META_TIMESTAMP_TIME, ST_TYPE_TIMESTAMP, "time", NULL},
    {ST_META_TIMESTAMP_DATETIME, ST_TYPE_TIMESTAMP, "datetime", NULL},
    {ST_META_SHA_SHORT, ST_TYPE_SHA, "short", NULL},
    {ST_META_SHA_40, ST_TYPE_SHA, "40", NULL},
    {ST_META_SHA_64, ST_TYPE_SHA, "64", NULL},
    {ST_META_FINGERPRINT_SHA256, ST_TYPE_FINGERPRINT, "sha256", NULL},
    {ST_META_FINGERPRINT_MD5, ST_TYPE_FINGERPRINT, "md5", NULL},
    {ST_META_DURATION_NS, ST_TYPE_DURATION, "ns", NULL},
    {ST_META_DURATION_US, ST_TYPE_DURATION, "us", NULL},
    {ST_META_DURATION_MS, ST_TYPE_DURATION, "ms", NULL},
    {ST_META_DURATION_S, ST_TYPE_DURATION, "s", NULL},
    {ST_META_DURATION_M, ST_TYPE_DURATION, "m", NULL},
    {ST_META_DURATION_H, ST_TYPE_DURATION, "h", NULL},
    {ST_META_DURATION_D, ST_TYPE_DURATION, "d", NULL},
    {ST_META_DURATION_W, ST_TYPE_DURATION, "w", NULL},
    {ST_META_RANGE_STEP, ST_TYPE_RANGE, "step", NULL},
    {ST_META_PERM_BITS, ST_TYPE_PERM_OCTAL, "bits", NULL},
};

/* metadata is a valid entry in the closed vocabulary. Semver component,
 * range-step and permission-bit parameters currently accept the complete
 * classified type. Other parameters discriminate concrete values and require
 * value evidence, not just a classifier bucket, in learner prefix queries. */
static inline SHELL_NONNULL(1) bool st_metadata_requires_value(
    const st_metadata_entry_t *metadata) {
  return metadata->type != ST_TYPE_SEMVER && metadata->type != ST_TYPE_RANGE &&
         metadata->type != ST_TYPE_PERM_OCTAL;
}

/* Required name references exactly length readable bytes; no terminator is
 * needed. This vocabulary lookup accepts unknown spellings and returns NULL.
 * type is a valid enum, supplied by the caller. */
static inline SHELL_NONNULL(2) const
    st_metadata_entry_t *st_metadata_lookup_span(st_token_type_t type,
                                                 const char *name,
                                                 size_t length) {
  for (size_t i = 0;
       i < sizeof(st_metadata_entries) / sizeof(st_metadata_entries[0]); i++) {
    const st_metadata_entry_t *entry = &st_metadata_entries[i];
    if (entry->type != type)
      continue;
    if ((strlen(entry->name) == length &&
         shell_ascii_equal_ci(name, entry->name, length)) ||
        (entry->alias && strlen(entry->alias) == length &&
         shell_ascii_equal_ci(name, entry->alias, length)))
      return entry;
  }
  return NULL;
}

/* NULL means no metadata spelling. Non-NULL name is a terminated string. */
static inline const st_metadata_entry_t *
st_metadata_lookup(st_token_type_t type, const char *name) {
  return name ? st_metadata_lookup_span(type, name, strlen(name)) : NULL;
}

/* Derive closed metadata from a concrete value. The caller supplies a valid
 * type and text references length readable bytes, even when length is zero.
 * Internal classifiers supply matching types; public token feeds may supply
 * caller classifications. Fixed-offset metadata validates its required span,
 * but syntax parsing and classification are not repeated here.
 *
 * This is the shared definition used by runtime parameter matching and learner
 * evidence. Metadata is textual: a caller-classified binary token has no value
 * refinement. Semver component parameters are type-wide and provide no single
 * common value ID; range/permission IDs retain their persistence spelling. */
static inline SHELL_NONNULL(2) st_metadata_id_t
    st_metadata_value_id(st_token_type_t type, const char *text,
                         size_t length) {
  if (memchr(text, '\0', length) != NULL)
    return ST_META_NONE;
  switch (type) {
  case ST_TYPE_SIZE:
  case ST_TYPE_DURATION: {
    size_t suffix = 0;
    if (length && text[0] == '-')
      suffix++;
    bool has_digit = false;
    while (suffix < length && (shell_ascii_digit((unsigned char)text[suffix]) ||
                               text[suffix] == '.')) {
      if (shell_ascii_digit((unsigned char)text[suffix]))
        has_digit = true;
      suffix++;
    }
    if (!has_digit)
      return ST_META_NONE;
    const st_metadata_entry_t *metadata =
        st_metadata_lookup_span(type, text + suffix, length - suffix);
    return metadata ? metadata->id : ST_META_NONE;
  }
  case ST_TYPE_UUID:
    /* UUID version metadata requires the canonical 36-byte span. */
    if (length != 36)
      return ST_META_NONE;
    return text[14] == '4'   ? ST_META_UUID_V4
           : text[14] == '5' ? ST_META_UUID_V5
                             : ST_META_NONE;
  case ST_TYPE_TIMESTAMP:
    /* Match only the span lengths admitted by the timestamp recognizer.
     * Caller-classified values need not have passed that recognizer. */
    return length == 10  ? ST_META_TIMESTAMP_DATE
           : length == 8 ? ST_META_TIMESTAMP_TIME
           : length == 19 || length == 20 || length == 24 || length == 25
               ? ST_META_TIMESTAMP_DATETIME
               : ST_META_NONE;
  case ST_TYPE_SHA:
    return length == 7    ? ST_META_SHA_SHORT
           : length == 40 ? ST_META_SHA_40
           : length == 64 ? ST_META_SHA_64
                          : ST_META_NONE;
  case ST_TYPE_FINGERPRINT:
    return length == 50   ? ST_META_FINGERPRINT_SHA256
           : length == 47 ? ST_META_FINGERPRINT_MD5
                          : ST_META_NONE;
  case ST_TYPE_RANGE:
    return ST_META_RANGE_STEP;
  case ST_TYPE_PERM_OCTAL:
    return ST_META_PERM_BITS;
  default:
    return ST_META_NONE;
  }
}

static inline bool st_type_supports_metadata(st_token_type_t type) {
  for (size_t i = 0;
       i < sizeof(st_metadata_entries) / sizeof(st_metadata_entries[0]); i++)
    if (st_metadata_entries[i].type == type)
      return true;
  return false;
}

static inline const st_metadata_entry_t *
st_wildcard_metadata(const char *wild_text, st_token_type_t wild_type) {
  if (!wild_text || !st_type_supports_metadata(wild_type))
    return NULL;
  const char *symbol = st_type_symbol[wild_type];
  size_t symbol_len = strlen(symbol);
  if (strncmp(wild_text, symbol, symbol_len) != 0 ||
      wild_text[symbol_len] != '.')
    return NULL;
  return st_metadata_lookup(wild_type, wild_text + symbol_len + 1);
}

/* The spelling is a valid canonical wildcard with explicit readable length,
 * matching wild_type. Unlike the C-string adapter, it needs no terminator and
 * does not repeat spelling validation. NULL means no parameter metadata. */
static inline SHELL_NONNULL(1) const
    st_metadata_entry_t *st_wildcard_metadata_span(const char *wild_text,
                                                   size_t length,
                                                   st_token_type_t wild_type) {
  size_t symbol_length = strlen(st_type_symbol[wild_type]);
  if (length == symbol_length)
    return NULL;
  const char *name = wild_text + symbol_length + 1;
  size_t name_length = length - symbol_length - 1;
  return st_metadata_lookup_span(wild_type, name, name_length);
}

#endif
