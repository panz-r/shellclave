#ifndef SHELL_TEST_INTERNAL_H
#define SHELL_TEST_INTERNAL_H

#include "shell_conditional_internal.h"
#include "shell_depgraph.h"
#include "shell_source_scan_work_internal.h"
#include "shell_test_grammar_internal.h"
#include <limits.h>
#include <stdint.h>
#include <string.h>

/* Private test evaluation. Words borrow immutable source and operation-owned
 * decoded or callback values. Prepare each complete logical argument once.
 * Values, reserved nodes and operand-role masks live in source-operation
 * scratch; snapshots borrow the canonical program through that operation.
 * Concrete parsing advances one cursor through counted shortcuts and general
 * fallback. Definite grammar failures stop enclosing parsing; they do not
 * rewind to a candidate group closer or replay an already consumed suffix.
 * FALSE/TRUE are Boolean possibilities; ERROR is a builtin argument failure,
 * which remains distinct while composing eagerly evaluated expressions. */
enum {
  SHELL_TEST_FALSE = 1u,
  SHELL_TEST_TRUE = 2u,
  SHELL_TEST_ERROR_RESULT = 4u
};
/* An admitted decimal positional test does not inspect variable state.
 * Index zero names the shell or script. Bash compares a signed intmax_t
 * against number_of_args(), which returns int; larger indices are absent. */
static inline unsigned shell_test_positional_status(intmax_t index) {
  return index < 0 || index > INT_MAX ? SHELL_TEST_FALSE
         : index == 0                 ? SHELL_TEST_TRUE
                                      : SHELL_TEST_FALSE | SHELL_TEST_TRUE;
}

/* The caller has accepted the accumulator as a signed decimal intmax_t. */
static inline intmax_t shell_test_number_value(shell_test_number_t number) {
  return !number.negative ? (intmax_t)number.magnitude
         : number.magnitude == (uintmax_t)INTMAX_MAX + 1u
             ? INTMAX_MIN
             : -(intmax_t)number.magnitude;
}

typedef struct {
  const char *source, *value;
  size_t length, value_length;
  bool known;
  bool number;
  intmax_t integer; /* Meaningful only when number is true. */
  uint32_t token;   /* Graph adapter argv ordinal; unused by the evaluator. */
} shell_test_value_t;

/* Install one decoded or validated callback value and prepare decimal integer
 * validity and value once, before route-state evaluation visits the program
 * repeatedly. A known malformed integer is a builtin argument error, distinct
 * from an unresolved value's possible success, false and error outcomes.
 * Resource failure leaves the previous value and numeric metadata intact. */
static inline SHELL_NONNULL(1, 2) bool shell_test_set_value(
    shell_test_value_t *value, const char *data, size_t length) {
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  shell_test_number_t number = {0};
  for (size_t i = 0; i < length && !number.invalid; ++i) {
    SHELL_SOURCE_WORD_SCAN(1);
    if (shell_source_work_exhausted())
      return false;
    shell_test_number_byte(&number, (unsigned char)data[i]);
  }
  value->value = data;
  value->value_length = length;
  value->known = true;
  value->number = number.digits && !number.invalid;
  value->integer = value->number ? shell_test_number_value(number) : 0;
  return true;
}
/* Either span may be NULL only for zero length. Identical immutable spans
 * require no byte comparison. For different spans
 * charge only the bounded chunks examined. Exhaustion is sticky; a caller
 * must not treat a false result on exhaustion as a proof of inequality. */
static inline bool shell_test_span_equal(const char *a, const char *b,
                                         size_t length) {
  if (a == b || !length)
    return true;
  while (length) {
    size_t chunk = length < 64u ? length : 64u;
    if (!shell_source_work_charge(chunk) || memcmp(a, b, chunk))
      return false;
    a += chunk;
    b += chunk;
    length -= chunk;
  }
  return true;
}

typedef struct {
  uint16_t left, right;
  uint8_t operation;
} shell_test_node_t;
typedef struct shell_test_program {
  shell_test_value_t *words;
  shell_test_node_t *nodes;
  shell_test_roles_t *operand_roles;
  uint8_t *file_comparisons; /* Possible kinds at each binary operator word. */
  uint16_t count, root, word_count;
  bool active, proven_error, uncertain, bracket;
  bool admission_error; /* Source-wide proof, retained across refreshes. */
  bool clean_options;   /* Same executor assumption on each grammar refresh. */
  /* Optional SAIR-only comparator for operands backed by retained immutable
   * storage. Temporary decoded literals and abstract projections are not
   * included in immutable_words. Ordinary compiled programs leave it NULL. */
  uint64_t immutable_words;
  bool (*span_equal)(const char *, const char *, size_t, void *);
  void *span_equal_context;
} shell_test_program_t;
typedef unsigned (*shell_test_lookup_t)(const char *name, size_t length,
                                        void *context);
typedef bool (*shell_test_assume_t)(const char *name, size_t length,
                                    unsigned presence, void *context);
typedef void (*shell_test_presence_observer_t)(const char *name, size_t length,
                                               void *context);
typedef void (*shell_test_file_observer_t)(const shell_test_value_t *word,
                                           unsigned tests, void *context);
typedef void (*shell_test_comparison_observer_t)(
    const shell_test_value_t *left, const shell_test_value_t *right,
    unsigned predicates, void *context);
#ifdef __cplusplus
extern "C" {
#endif
/* Prepare a static word value in operation scratch; dynamic words remain
 * unresolved. Returns false on source resource exhaustion, leaving no
 * borrowed value or new scratch reservation. */
bool shell_test_prepare_value(const char *source, size_t length,
                              shell_test_value_t *value) SHELL_NONNULL(1, 3);
/* words has count prepared entries, count <= SHELL_DEP_MAX_TOKENS. A NULL
 * words pointer is meaningful only when count is zero. bracket removes its
 * final, statically established ] before applying Bash argument-count rules.
 * Failed compilation clears the output and releases its new scratch. */
bool shell_test_compile(shell_test_value_t *words, size_t count, bool bracket,
                        shell_test_program_t *program,
                        shell_bash_option_domain_t option_domain)
    SHELL_NONNULL(4);
/* Refresh a program produced by shell_test_compile in its reserved storage
 * after prepared values change. Call before body snapshots read it; words
 * retain their source-token map. Returns false when a traversal frame or
 * scratch could not be obtained or source resources are exhausted. A failed
 * refresh has no usable program until a successful refresh. */
bool shell_test_refresh(shell_test_program_t *program) SHELL_NONNULL(1);
/* Admission has proved that every grammar path ends in an argument error. */
void shell_test_prove_error(shell_test_program_t *program) SHELL_NONNULL(1);
/* condition is a complete supported parse of this unchanged source. The
 * program borrows decoded values from operation scratch; output storage is
 * distinct. Tree node ordinals remain stable in the compiled program. On
 * resource failure the output is cleared and new scratch is released. */
bool shell_test_compile_conditional(const char *source,
                                    const shell_conditional_t *condition,
                                    shell_test_program_t *program,
                                    shell_bash_option_domain_t option_domain)
    SHELL_NONNULL(1, 2, 3);
/* index identifies a primary in a compiled conditional program. Presence
 * leaves retain their state lookup; other primaries install captured truth. */
void shell_test_set_condition_result(shell_test_program_t *program,
                                     unsigned index, bool known, bool truth)
    SHELL_NONNULL(1);
/* Unknown arithmetic can mutate bindings during evaluation. Forget presence
 * leaves in this conditional program before any further state lookup. */
void shell_test_forget_condition_presence(shell_test_program_t *program)
    SHELL_NONNULL(1);
/* True only for a certain, error-free grammar containing scalar/string/
 * decimal predicates and Boolean operators, with plain scalar names for
 * presence queries. This excludes opaque, file, descriptor and array tests.
 * Operator-looking data operands are excluded from this additional slice.
 * Argument errors (e.g. invalid numeric values) are still evaluated. */
bool shell_test_is_pure_scalar(const shell_test_program_t *program)
    SHELL_NONNULL(1);
enum {
  SHELL_TEST_STATIC_RETURN_WORDS = 16,
  SHELL_TEST_STATIC_RETURN_BYTES = 4096
};
/* Return the possible Boolean outcomes for bounded literal argv in the
 * admitted test grammar; zero if no raw-return certificate is available.
 * Replaces file_polarity with signed SHELL_DEP_TEST_FILE_* only if one
 * nonempty literal metadata primary determines the raw result. The
 * program still describes the original words, before argument refresh.
 * Optional metadata_lanes receives four bits per original word (up to
 * SHELL_TEST_STATIC_RETURN_WORDS), keyed by a file primary's left operand.
 * The nibble uses the same order as SHELL_DEP_EDGE_FLAG_METADATA_LANES,
 * without its shift. Only certain raw-return grammar supplies lanes. */
/* Counted test/[ string forms whose one whole quoted scalar operand
 * cannot change argv arity or select a variable-writing interpretation.
 * Reuse the same source recipe in raw-return certification and retained
 * scalar predicates. The returned empty lane is raw, before list negation. */
typedef struct {
  shell_dep_scalar_string_test_t test;
  unsigned operand, literal; /* UINT_MAX means an implicit empty literal. */
  bool match_success;
} shell_test_scalar_string_recipe_t;

/* The counted source comparison exposes the literal and exact polarity
 * for a consumer already holding a known scalar. */
/* Counted test/[ string equality source shape, before list negation.
 * The caller separately admits both operands as one field. */
bool shell_test_counted_string_equality_words(const shell_test_value_t *words,
                                              size_t count, bool bracket,
                                              unsigned operands[2],
                                              bool *equal_on_success)
    SHELL_NONNULL(1, 4, 5);

/* One counted ordinary test pair has exactly one positional and one named
 * scalar. Both operands must be quote-protected one-field references. */
bool shell_test_mixed_scalar_references(const shell_test_value_t *words,
                                        const unsigned operands[2],
                                        unsigned *index, const char **name,
                                        size_t *length, bool *positional_left)
    SHELL_NONNULL(1, 2, 3, 4, 5, 6);

/* Same counted recipe for one injective quoted scalar-affix field versus
 * one literal. The designated raw return observes the nonempty middle. */
bool shell_test_scalar_affix_witness(const shell_test_value_t *words,
                                     unsigned count, bool bracket,
                                     shell_dep_scalar_equality_witness_t *test,
                                     char *bytes, size_t capacity,
                                     size_t *written, unsigned *operand)
    SHELL_NONNULL(1, 4, 5, 7);

bool shell_test_scalar_string_recipe(const shell_test_value_t *words,
                                     size_t count, bool bracket,
                                     shell_test_scalar_string_recipe_t *out)
    SHELL_NONNULL(1, 4);

/* Bare or simply quoted contiguous ordinary variable presence name. */
bool shell_test_static_presence_name(const char **word, size_t *width)
    SHELL_NONNULL(1, 2);
bool shell_test_scalar_presence(const shell_test_value_t *words, size_t count,
                                bool bracket, const char **name, size_t *length,
                                bool *set_on_success) SHELL_NONNULL(1, 4, 5, 6);
bool shell_test_positional_presence(const shell_test_value_t *words,
                                    size_t count, bool bracket,
                                    const char **name, size_t *length,
                                    bool *set_on_success)
    SHELL_NONNULL(1, 4, 5, 6);
bool shell_test_positional_pair(const shell_test_value_t *words, size_t count,
                                bool bracket, unsigned indices[2],
                                unsigned operands[2], bool *equal_on_success)
    SHELL_NONNULL(1, 4, 5, 6);
bool shell_test_positional_string(const shell_test_value_t *words, size_t count,
                                  bool bracket, unsigned *index,
                                  unsigned *operand, unsigned *literal,
                                  bool *equal_on_success)
    SHELL_NONNULL(1, 4, 5, 6, 7);
bool shell_test_scalar_observation(const shell_test_value_t *words,
                                   size_t count, bool bracket,
                                   shell_dep_scalar_string_test_t *out,
                                   unsigned *operand) SHELL_NONNULL(1, 4);

/* Counted byte equality/inequality between two quoted scalar or
 * latest-child references, optionally negated by a literal builtin !. */
bool shell_test_scalar_comparison(const shell_test_value_t *words, size_t count,
                                  bool bracket,
                                  shell_dep_scalar_comparison_t *out,
                                  unsigned operands[2]) SHELL_NONNULL(1, 4);

bool shell_test_scalar_numeric(const shell_test_value_t *words, size_t count,
                               bool bracket,
                               shell_dep_scalar_numeric_test_t *out,
                               unsigned *operand) SHELL_NONNULL(1, 4);

bool shell_test_mixed_scalar_numeric(const shell_test_value_t *words,
                                     size_t count, bool bracket,
                                     shell_dep_scalar_numeric_test_t *out,
                                     unsigned operands[2], unsigned *index)
    SHELL_NONNULL(1, 4, 5, 6);
bool shell_test_positional_length_pair(const shell_test_value_t *words,
                                       size_t count, bool bracket,
                                       shell_dep_scalar_length_test_t *out,
                                       unsigned operands[2],
                                       unsigned indices[2])
    SHELL_NONNULL(1, 4, 5, 6);
bool shell_test_positional_numeric_pair(const shell_test_value_t *words,
                                        size_t count, bool bracket,
                                        shell_dep_scalar_numeric_test_t *out,
                                        unsigned operands[2],
                                        unsigned indices[2])
    SHELL_NONNULL(1, 4, 5, 6);
bool shell_test_positional_numeric(const shell_test_value_t *words,
                                   size_t count, bool bracket,
                                   shell_dep_scalar_numeric_test_t *out,
                                   unsigned *operand, unsigned *index)
    SHELL_NONNULL(1, 4, 6);

/* A counted integer comparison of the character count of one quoted
 * ordinary scalar. The bound is Bash test's signed decimal grammar, not
 * the arithmetic grammar used by [[ or ((. */
bool shell_test_scalar_length(const shell_test_value_t *words, size_t count,
                              bool bracket, shell_dep_scalar_length_test_t *out,
                              unsigned *operand) SHELL_NONNULL(1, 4);

bool shell_test_positional_length(const shell_test_value_t *words, size_t count,
                                  bool bracket,
                                  shell_dep_scalar_length_test_t *out,
                                  unsigned *operand, unsigned *index)
    SHELL_NONNULL(1, 4, 6);

unsigned shell_test_affix_contradiction(const shell_test_value_t *words,
                                        unsigned count, bool bracket)
    SHELL_NONNULL(1);

unsigned shell_test_literal_return(const shell_test_program_t *program,
                                   int8_t *file_polarity,
                                   uint64_t *metadata_lanes)
    SHELL_NONNULL(1, 2);
/* Numeric operand slots of an already admitted concrete grammar. */
uint64_t shell_test_numeric_operand_mask(const shell_test_program_t *program)
    SHELL_NONNULL(1);
/* Prove a certain pure grammar with abstract string data operands. Masks
 * index program words, not command tokens. Unknown operand bytes are never
 * installed as static strings. Lookup/grammar roles cannot consume abstract
 * data; numeric roles require exact outputs in every feasible category or
 * a proved integer range. A non-unique or erroneous result is not a guard
 * proof. */
/* Exact *outputs* for individual scalar categories. Never substitute a
 * representative nonempty input. The byte cap keeps refinement independent
 * of the size of an environment value, including in graph validation. */
enum {
  SHELL_TEST_CATEGORY_VALUE_BYTES = 256,
  SHELL_TEST_CATEGORY_VALUE_AXES = 3,
  SHELL_TEST_CATEGORY_VALUE_COUNT = 27,
  SHELL_TEST_CATEGORY_LOCALE_AXES = 2,
  SHELL_TEST_CATEGORY_LOCALE_STRIDE = 9,
  SHELL_TEST_CATEGORY_AFFIX_BYTES = 32,
};
/* Disjoint guaranteed runs at the ends of an otherwise unknown output.
 * The middle is never populated with a representative scalar value. */
typedef struct {
  uint16_t min_bytes; /* Saturating lower bound; not a character count. */
  uint8_t prefix_length, suffix_length;
  bool middle_nonempty;
  char prefix[SHELL_TEST_CATEGORY_AFFIX_BYTES];
  char suffix[SHELL_TEST_CATEGORY_AFFIX_BYTES];
} shell_test_category_affix_t;
/* Exact temporary word outputs for the two executor character modes.
 * These are not published graph values. */
typedef struct {
  uint16_t lengths[2];
  char bytes[2][SHELL_TEST_CATEGORY_VALUE_BYTES];
} shell_test_locale_values_t;

typedef struct {
  shell_test_locale_values_t locale;
  /* Base 3, first axis least significant. Domain includes every feasible
   * tuple; states marks those with proved exact outputs. */
  unsigned domain, states, axis_count;
  /* A complete two-axis grid may retain both locale outputs in unused
   * slots. Domain/states always index scalar tuples, never locale slots. */
  bool locale_paired;
  /* A partial joint grid can prove an individual mode's output without
   * proving the other mode. These bits index physical output slots. */
  unsigned mode_states;
  bool data_only; /* Every feasible output was proved non-operator data. */
  shell_test_category_affix_t decoded; /* Owned complete literal affixes. */
  unsigned nonempty; /* Proven nonempty output, including incomplete tuples. */
  shell_dep_scalar_literal_t names[SHELL_TEST_CATEGORY_VALUE_AXES];
  unsigned categories[SHELL_TEST_CATEGORY_VALUE_AXES];
  uint16_t lengths[SHELL_TEST_CATEGORY_VALUE_COUNT];
  char bytes[SHELL_TEST_CATEGORY_VALUE_COUNT][SHELL_TEST_CATEGORY_VALUE_BYTES];
  shell_test_category_affix_t affixes[SHELL_TEST_CATEGORY_VALUE_COUNT];
} shell_test_category_values_t;

static inline SHELL_NONNULL(1) unsigned shell_test_category_slot(
    const shell_test_category_values_t *v, unsigned tuple, bool utf8) {
  return tuple +
         (v->locale_paired && utf8 ? SHELL_TEST_CATEGORY_LOCALE_STRIDE : 0u);
}

static inline SHELL_NONNULL(1) bool shell_test_category_output_exact(
    const shell_test_category_values_t *v, unsigned tuple, bool utf8) {
  return (v->states & (1u << tuple)) ||
         (v->locale_paired &&
          (v->mode_states & (1u << shell_test_category_slot(v, tuple, utf8))));
}

static inline SHELL_NONNULL(1) bool shell_test_category_complete(
    const shell_test_category_values_t *v) {
  return v->domain && v->states == v->domain;
}

/* Invert a restricted literal transform against one concrete output. A
 * successful enumeration covers every possible input, not a witness set;
 * necessary candidates may be retained when exact replay is not proved.
 * Empty is a separate category and does not consume an exclusion slot. */
enum {
  SHELL_TEST_INVERSE_NONE,
  SHELL_TEST_INVERSE_FIRST,
  SHELL_TEST_INVERSE_PREFIX,
  SHELL_TEST_INVERSE_SUFFIX,
  SHELL_TEST_INVERSE_GLOBAL,
  SHELL_TEST_INVERSE_PREFIX_SLICE,
  SHELL_TEST_INVERSE_TAIL_SLICE,
  SHELL_TEST_INVERSE_SET_PREFIX,
  SHELL_TEST_INVERSE_SET_SUFFIX,
  SHELL_TEST_INVERSE_LONGEST_PREFIX,
  SHELL_TEST_INVERSE_LONGEST_SUFFIX,
  SHELL_TEST_INVERSE_SET_FIRST_REPLACE,
  SHELL_TEST_INVERSE_SET_PREFIX_REPLACE,
  SHELL_TEST_INVERSE_SET_SUFFIX_REPLACE,
  SHELL_TEST_INVERSE_SET_GLOBAL_REPLACE,
  SHELL_TEST_INVERSE_BYTES = 65,
};
typedef struct {
  unsigned mode;
  shell_dep_scalar_literal_t pattern, replacement;
  size_t width; /* Character count for a bounded prefix or tail slice. */
} shell_test_literal_inverse_t;
typedef struct {
  size_t count;
  bool empty;
  uint32_t lengths[SHELL_DEP_SCALAR_MAX_EXCLUSIONS];
  char bytes[SHELL_DEP_SCALAR_MAX_EXCLUSIONS][SHELL_TEST_INVERSE_BYTES];
} shell_test_preimages_t;
/* Failure clears the inventory; no partial candidate set is published. */
bool shell_test_literal_preimages(const shell_test_literal_inverse_t *inverse,
                                  const char *target, size_t length,
                                  shell_test_preimages_t *out)
    SHELL_NONNULL(1, 2, 4);

/* Repeated stable parameter fragments with literal gaps between them.
 * The template describes only the middle (exterior affixes are retained
 * separately). Source and offsets borrow the admitted word or a bounded
 * scratch template containing complete independently resolved slots. */
enum { SHELL_TEST_REPEAT_LIMIT = 16, SHELL_TEST_REPEAT_SOURCE_BYTES = 4096 };
typedef struct {
  const char *source;
  uint16_t starts[SHELL_TEST_REPEAT_LIMIT];
  uint16_t ends[SHELL_TEST_REPEAT_LIMIT];
  uint16_t gap_bytes;
  uint8_t count;
  bool input_identity; /* Identity on nonempty input, not on all states. */
  bool direct;         /* Ordinary direct reference, independent of spelling. */
  bool nonempty_only;  /* Mixed identities agree only on the nonempty axis. */
  /* Properties of ONE contribution, not of its concatenated repetitions.
   * Initialized by the abstract proof adapter, not by syntax discovery. */
  unsigned maybe_nonempty_states, surely_nonempty_states;
  uint32_t max_chars;
  size_t
      length_chars_lower; /* Locale-independent lower bound from exact input. */
  size_t
      length_bytes_upper; /* Known input byte count for a length transform. */
  bool length_two_modes;  /* Strict UTF-8: lower/upper are the two exact counts.
                           */
  char transform;
  bool finite;
  shell_dep_scalar_literal_t alternate;
} shell_test_repeat_t;
/* On failure, leave the original span unchanged. */
bool shell_test_repeat_middle(const shell_test_repeat_t *repeat,
                              shell_dep_scalar_literal_t *middle)
    SHELL_NONNULL(1, 2);

/* One stable contribution with literal slots before, between and after its
 * occurrences. Compare only templates whose contribution identity has
 * independently been established. A fixed result is a necessary value,
 * not a witness or proof that the input can actually produce that value. */
enum {
  SHELL_TEST_EQUATION_UNKNOWN,
  SHELL_TEST_EQUATION_DISJOINT,
  SHELL_TEST_EQUATION_IDENTICAL,
  SHELL_TEST_EQUATION_WIDTH,
  SHELL_TEST_EQUATION_FIXED,
};
typedef struct {
  unsigned kind;
  size_t width;
  char bytes[SHELL_TEST_INVERSE_BYTES];
} shell_test_word_equation_t;
void shell_test_word_equation(
    const shell_test_repeat_t *a, shell_dep_scalar_literal_t ap,
    shell_dep_scalar_literal_t as, const shell_test_repeat_t *b,
    shell_dep_scalar_literal_t bp, shell_dep_scalar_literal_t bs,
    shell_test_word_equation_t *out) SHELL_NONNULL(1, 4, 7);

typedef struct {
  const void *identity; /* Same current scalar, not just the same fact kind. */
  shell_dep_scalar_literal_t prefix, suffix;
  const shell_dep_entry_scalar_t *exclusions;
  /* Input exclusions are not output exclusions for a nonidentity transform. */
  shell_test_literal_inverse_t inverse;
  const shell_dep_entry_scalar_t *inverse_fact;
  shell_test_repeat_t repeat;
  /* A default may select this literal rather than the excluded scalar.
   * For finite selectors the middle is either empty or this literal. */
  shell_dep_scalar_literal_t alternate;
  bool finite, middle_nonempty;
  /* Feasible categories of the underlying scalar for finite selectors. */
  unsigned finite_states;
  /* Category-wise nullness of the middle, not invented scalar bytes.
   * Zero scalar_states means no such relation is retained. */
  unsigned scalar_states, maybe_nonempty_states, surely_nonempty_states;
  /* Stable scalar name and transform, even when no entry fact exists.
   * Used only for identical transformations / correlated finite selectors. */
  shell_dep_scalar_literal_t scalar_name, transform_operand;
  char transform;
  bool decimal_nonzero; /* Length of a proved-nonempty scalar. */
  size_t
      length_chars_lower; /* Locale-independent lower bound from exact input. */
  size_t length_bytes_upper; /* Nonzero upper bound from known input bytes. */
  bool length_two_modes; /* Strict UTF-8, not a general interval endpoint. */
  uint32_t middle_max_chars; /* Nonzero bound in executor characters. */
  /* Identical complete, total, side-effect-free multi-fragment expressions
   * at the same scalar state have identical output, even without facts. */
  shell_dep_scalar_literal_t stable_word;
  /* Optional additional constraints for one selected category tuple. The
   * projection owns these bytes for the duration of the proof. */
  const shell_test_category_affix_t *projected_affix;
  const shell_test_locale_values_t *locale_values; /* Borrow proof storage. */
} shell_test_abstract_constraint_t;
enum {
  SHELL_TEST_SCALAR_ABSENT = 1u,
  SHELL_TEST_SCALAR_EMPTY = 2u,
  SHELL_TEST_SCALAR_NONEMPTY = 4u,
  SHELL_TEST_SCALAR_ANY = 7u,
};
/* A necessary equality condition for an abstract operand and a concrete
 * literal. False proves disjointness; true does NOT prove a match. */
bool shell_test_abstract_may_equal_literal(
    const shell_test_abstract_constraint_t *constraint, const char *bytes,
    size_t length) SHELL_NONNULL(1, 2);
/* Sufficient proofs for abstract fields in pure test/[ grammar. Integer
 * proofs currently cover scalar lengths with magnitude-preserving affixes. */
bool shell_test_abstract_data_only(
    const shell_test_abstract_constraint_t *constraint) SHELL_NONNULL(1);
bool shell_test_abstract_integer(
    const shell_test_abstract_constraint_t *constraint) SHELL_NONNULL(1);
/* Render the complete admitted word for a fixed executor character mode.
 * Finite mode projections or length contributions of strictly valid exact
 * UTF-8 input qualify. The result is temporary proof storage, never a
 * published argv value. A failed projection leaves bytes and length
 * unchanged. */
bool shell_test_locale_word(const shell_test_abstract_constraint_t *constraint,
                            bool utf8,
                            char bytes[SHELL_TEST_CATEGORY_VALUE_BYTES],
                            size_t *length) SHELL_NONNULL(1, 3, 4);
/* SAIR-only stable scalar lookups: repeated presence tests share a state. */
unsigned shell_test_evaluate_stable_scalars(const shell_test_program_t *program,
                                            shell_test_lookup_t lookup,
                                            void *context) SHELL_NONNULL(1, 2);
unsigned shell_test_evaluate_abstract(
    const shell_test_program_t *program, uint64_t abstract, uint64_t nonempty,
    const shell_test_abstract_constraint_t *constraints,
    const shell_test_category_values_t *projections, shell_test_lookup_t lookup,
    void *context) SHELL_NONNULL(1, 4, 5, 6);
unsigned shell_test_evaluate(const shell_test_program_t *program,
                             shell_test_lookup_t lookup, void *context)
    SHELL_NONNULL(1, 2, 3);
/* All observation walks stop on terminal source resource failure, including
 * failure recorded by a visitor. Callers must check the resource state before
 * using a partially collected inventory. */
/* Report static scalar lookup targets reachable in the compiled expression.
 * Names borrow decoded program values; orphaned nodes from a failed parse and
 * ordinary string operands are excluded. No source traversal or allocation. */
void shell_test_observe_presence(const shell_test_program_t *program,
                                 shell_test_presence_observer_t observer,
                                 void *context) SHELL_NONNULL(1, 2, 3);
/* Report possible filesystem predicates on grammar-selected operand words.
 * Unresolved operator roles can contribute several kinds to an operand;
 * structural/operator words and the bracket terminator are not operands. */
void shell_test_observe_files(const shell_test_program_t *program,
                              shell_test_file_observer_t observer,
                              void *context) SHELL_NONNULL(1, 2, 3);
void shell_test_observe_comparisons(const shell_test_program_t *program,
                                    shell_test_comparison_observer_t observer,
                                    void *context) SHELL_NONNULL(1, 2, 3);
/* Visit string equality/inequality operands in a certain pure template.
 * Source spans remain available even for temporary dynamic markers. */
void shell_test_observe_string_equalities(
    const shell_test_program_t *program,
    void (*observer)(const shell_test_value_t *, const shell_test_value_t *,
                     void *),
    void *context) SHELL_NONNULL(1, 2);
/* Visit unary string predicates in the same certain pure template. */
void shell_test_observe_string_nullness(
    const shell_test_program_t *program,
    void (*observer)(const shell_test_value_t *, void *), void *context)
    SHELL_NONNULL(1, 2);
/* Refine only facts implied by the desired Boolean result. Error alternatives
 * prevent false-result refinement. Callbacks own path-local fact storage.
 * False on callback rejection or source resource exhaustion. */
bool shell_test_require(const shell_test_program_t *program, unsigned desired,
                        shell_test_lookup_t lookup, shell_test_assume_t assume,
                        void *context) SHELL_NONNULL(1, 3, 4, 5);

#ifdef __cplusplus
}
#endif

#endif
