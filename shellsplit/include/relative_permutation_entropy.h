#ifndef RELATIVE_PERMUTATION_ENTROPY_H
#define RELATIVE_PERMUTATION_ENTROPY_H

#include "shell_contract.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Relative Permutation Entropy
 *
 * Compares a string's entropy with entropy measured over permutations of the
 * same bytes.
 */

/**
 * Calculate n-gram entropy
 * @param s  Input string
 * @param n  N-gram size (1 for char, 2 for 2-gram)
 * @return   Entropy in bits, or NAN for an unsupported n or a string with more
 *           than UINT32_MAX n-grams
 */
double shell_rpe_ngram_entropy(const char *s, int n) SHELL_NONNULL(1);

/**
 * Calculate median permutation entropy
 * @param s        Input string
 * @param n_perms Number of permutations to sample
 * @param n       N-gram size
 * @return        Median entropy of permutations (the mean of the two middle
 *                values for an even count), or NAN for invalid input or
 *                allocation failure. Unigram entropy (n == 1) does not depend
 *                on character order, so it is the ordinary entropy and needs
 *                no allocation. A string shorter than 12 bytes is not
 *                permuted: the result is its own entropy.
 */
double shell_rpe_permutation_entropy(const char *s, int n_perms, int n)
    SHELL_NONNULL(1);

/**
 * Calculate relative entropy ratio
 * @param s        Input string
 * @param n_perms Number of permutations to sample
 * @param n       N-gram size
 * @return        Ratio: H(original) / H(permuted), or NAN for invalid input or
 *                allocation failure. The ratio is 2 when the permuted entropy
 *                is 0. A string shorter than 12 bytes, or n == 1, is not
 *                permuted, so the ratio is 1 (2 at entropy 0).
 */
double shell_rpe_relative_entropy_ratio(const char *s, int n_perms, int n)
    SHELL_NONNULL(1);

/**
 * Calculate conditional entropy H(Char_i | Char_{i-1})
 * @param s  Input string
 * @return   Conditional entropy in bits, or NAN for a string longer than
 *           UINT32_MAX bytes
 */
double shell_rpe_conditional_entropy(const char *s) SHELL_NONNULL(1);

/**
 * Calculate median conditional entropy over permutations
 * @param s        Input string
 * @param n_perms Number of permutations to sample
 * @return        Median conditional entropy of permutations (the mean of the
 *                two middle values for an even count), or NAN for invalid
 *                input or allocation failure. A string shorter than 12
 *                bytes is not permuted: the result is its own conditional
 *                entropy.
 */
double shell_rpe_permutation_conditional_entropy(const char *s, int n_perms)
    SHELL_NONNULL(1);

/**
 * Calculate relative conditional entropy ratio
 * @param s        Input string
 * @param n_perms Number of permutations to sample
 * @return        Ratio: H_cond(original) / H_cond(permuted), or NAN for
 *                invalid input or allocation failure. The ratio is 2 when the
 *                permuted entropy is 0. A string shorter than 12 bytes is not
 *                permuted, so the ratio is 1 (2 at entropy 0).
 */
double shell_rpe_relative_conditional_entropy(const char *s, int n_perms)
    SHELL_NONNULL(1);

#ifdef __cplusplus
}
#endif

#endif /* RELATIVE_PERMUTATION_ENTROPY_H */
