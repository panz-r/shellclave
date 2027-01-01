#ifndef SHELL_PRODUCT_H
#define SHELL_PRODUCT_H
#include "shell_source.h"
#ifdef __cplusplus
extern "C" {
#endif
/* Bounded literal comma lists. No shell is run. A plan indexes a
 * single borrowed, unchanged source word, not a quoted value. The
 * rightmost list varies fastest; duplicate alternatives are distinct.
 * Storage is proportional to the bounded recipe, not its product. */
enum {
  SHELL_PRODUCT_PIECES = 24,
  SHELL_PRODUCT_SPANS = 64,
  SHELL_PRODUCT_FIELDS = 64,
  SHELL_PRODUCT_BYTES = 4096
};
typedef struct {
  uint16_t start, length;
  int32_t number; /* Synthetic numeric alternatives retain their full source
                     spelling. */
  uint8_t generated, padding;
} shell_product_atom_t;
typedef struct {
  uint8_t first, count, stride;
} shell_product_piece_t;
typedef struct {
  unsigned count, width;
  shell_product_atom_t atoms[SHELL_PRODUCT_SPANS];
  shell_product_piece_t pieces[SHELL_PRODUCT_PIECES];
} shell_product_plan_t;
/* Check one candidate spelling. Leave disjoint out unchanged on refusal.
 * Only nonempty literal ASCII alternatives, without quotes or ranges. */
shell_dep_error_t shell_product_plan(const char *word, size_t length,
                                     shell_product_plan_t *out)
    SHELL_NONNULL(1, 3);
/* Render one proposed zero-based rank from a successful plan and
 * its original word. Destination capacity is in bytes, no terminator.
 * Disjoint output and length are unchanged on refusal. */
shell_dep_error_t
shell_product_render(const shell_product_plan_t *plan, const char *word,
                     unsigned rank, char *out, size_t capacity, size_t *length)
    SHELL_NONNULL(1, 2, 4, 6);
/* Allocate one record per proposed raw word. Retain the immutable
 * bank and records through every analysis using the table. Each
 * occurrence has separate bytes even when another rank is identical.
 * offsets[count] is one past the last materialized field. */
typedef struct {
  shell_product_plan_t plan;
  shell_source_span_t word;
  unsigned offsets[SHELL_PRODUCT_FIELDS + 1];
} shell_product_t;
typedef struct {
  const shell_product_t *items;
  unsigned count, base, used;
} shell_product_table_t;
/* Check count positive, the ordered, non-overlapping candidate word
 * ranges inside the original used bytes, recipe limits and capacity.
 * Supply count scratch records disjoint from bank, words and out.
 * Failure leaves bank and out unchanged; scratch is unspecified.
 * Preparation also supports decimal and same-case ASCII letter
 * sequences with optional signed step, and empty list alternatives.
 * Raw ranks include null products; unquoted argv omits zero-byte
 * results after composition. Whole-field projections keep empty axes.
 * Each generated number depends on its entire range expression.
 * On success use out->used as the new immutable bank size. */
shell_dep_error_t
shell_product_prepare(char *bank, size_t used, size_t capacity,
                      const shell_source_span_t *words, unsigned count,
                      shell_product_t *scratch, shell_product_table_t *out)
    SHELL_NONNULL(1, 4, 6, 7);
/* Resolve exactly one source word or a nonempty interval in a
 * single generated occurrence. All references borrow a successful
 * unchanged table. A boundary-crossing interval returns false. */
const shell_product_t *shell_product_site(const shell_product_table_t *,
                                          shell_source_span_t) SHELL_NONNULL(1);
typedef struct {
  const shell_product_t *site;
  unsigned rank, offset;
  bool whole;
} shell_product_ref_t;
bool shell_product_find(const shell_product_table_t *, shell_source_span_t,
                        shell_product_ref_t *) SHELL_NONNULL(1, 3);
/* Source slices in output order. axis is one-based among lists,
 * zero for fixed text. choice is one-based inside that list.
 * Return zero for an absent or cross-field interval. Provide room
 * for SHELL_PRODUCT_PIECES results. No storage is retained. */
typedef struct {
  shell_source_span_t
      bytes; /* Contributing source; full expression for generated axes. */
  shell_source_span_t value; /* Actual slice inside the field bank. */
  unsigned axis, choice;
} shell_product_source_t;
unsigned shell_product_project(const shell_product_table_t *,
                               shell_source_span_t, shell_product_source_t *)
    SHELL_NONNULL(1, 3);
#ifdef __cplusplus
}
#endif
#endif
