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
#ifdef __cplusplus
}
#endif
#endif
