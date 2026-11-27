#include <math.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "alloc.h"
#include "relative_permutation_entropy.h"

// Function to compute Shannon entropy for n-grams
double shell_rpe_ngram_entropy(const char *s, int n) {
  if ((n != 1) && (n != 2))
    return NAN;
  uint32_t freq[256 * 256] = {0}; // Supports up to 2-grams
  size_t total_ngrams = 0;
  size_t len = strlen(s);

  if (len < (size_t)n)
    return 0.0;
  /* The counts are 32 bits wide. */
  if (len - (size_t)n + 1 > UINT32_MAX)
    return NAN;

  for (size_t i = 0; i <= len - (size_t)n; i++) {
    int index = 0;
    for (int j = 0; j < n; j++) {
      index = (index << 8) | (unsigned char)s[i + j];
    }
    freq[index]++;
    total_ngrams++;
  }

  if (total_ngrams == 0)
    return 0.0;

  double entropy = 0.0;
  for (int i = 0; i < 256 * 256; i++) {
    if (freq[i] == 0)
      continue;
    double p = (double)freq[i] / total_ngrams;
    entropy -= p * log2(p);
  }

  return entropy;
}

// Forward declaration
void fixed_permute_string(char *s, int perm_index);

/* The median of count sorted values: the middle one, or the mean of the two
 * middle ones for an even count. count is positive. */
static double sorted_median(const double *sorted, int count) {
  size_t middle = (size_t)count / 2;
  return count % 2 ? sorted[middle]
                   : (sorted[middle - 1] + sorted[middle]) / 2.0;
}

// Conditional entropy H(Char_i | Char_{i-1}) - entropy of char given previous
// char
double shell_rpe_conditional_entropy(const char *s) {
  uint32_t bigram_freq[256][256] = {0};
  uint32_t char_freq[256] = {0};
  uint32_t total_bigrams = 0;

  size_t len = strlen(s);
  if (len < 2)
    return 0.0;
  /* The counts are 32 bits wide. */
  if (len - 1 > UINT32_MAX)
    return NAN;

  for (size_t i = 1; i < len; i++) {
    unsigned char prev = (unsigned char)s[i - 1];
    unsigned char curr = (unsigned char)s[i];
    bigram_freq[prev][curr]++;
    char_freq[prev]++;
    total_bigrams++;
  }

  if (total_bigrams == 0)
    return 0.0;

  double entropy = 0.0;
  for (int x = 0; x < 256; x++) {
    if (char_freq[x] == 0)
      continue;

    for (int y = 0; y < 256; y++) {
      if (bigram_freq[x][y] == 0)
        continue;

      double p_xy = (double)bigram_freq[x][y] / total_bigrams;
      double p_y_given_x = (double)bigram_freq[x][y] / char_freq[x];
      entropy -= p_xy * log2(p_y_given_x);
    }
  }

  return entropy;
}

// Median conditional entropy over permutations
double shell_rpe_permutation_conditional_entropy(const char *s, int n_perms) {
  if (n_perms <= 0)
    return NAN;
  if (strlen(s) < 12) {
    return shell_rpe_conditional_entropy(s);
  }

  size_t length = strlen(s);
  if ((size_t)n_perms > SIZE_MAX / sizeof(double))
    return NAN;
  double *entropies = malloc((size_t)n_perms * sizeof(*entropies));
  char *perm = malloc(length + 1);
  if (!entropies || !perm) {
    free(entropies);
    free(perm);
    return NAN;
  }

  for (int i = 0; i < n_perms; i++) {
    memcpy(perm, s, length + 1);
    fixed_permute_string(perm, i);
    entropies[i] = shell_rpe_conditional_entropy(perm);
  }

  // Sort to find median
  for (int i = 0; i < n_perms - 1; i++) {
    for (int j = i + 1; j < n_perms; j++) {
      if (entropies[i] > entropies[j]) {
        double temp = entropies[i];
        entropies[i] = entropies[j];
        entropies[j] = temp;
      }
    }
  }

  double median = sorted_median(entropies, n_perms);
  free(entropies);
  free(perm);
  return median;
}

// Relative conditional entropy ratio
double shell_rpe_relative_conditional_entropy(const char *s, int n_perms) {
  if (n_perms <= 0)
    return NAN;
  double H_original = shell_rpe_conditional_entropy(s);
  double H_permuted = shell_rpe_permutation_conditional_entropy(s, n_perms);
  if (H_permuted == 0.0) {
    return 2.0; /* A zero permuted entropy would divide by zero; defined as 2.
                 */
  }
  return H_original / H_permuted;
}

// Simple deterministic pseudo-random based on seed
static unsigned int deterministic_rand(unsigned int seed) {
  return (seed * 1103515245 + 12345) & 0x7fffffff;
}

// Function to generate a permutation of a string (in-place) using Fisher-Yates
void fixed_permute_string(char *s, int perm_index) {
  size_t len = strlen(s);
  if (len <= 1)
    return;

  // Use perm_index as the initial seed
  unsigned int seed = perm_index;
  for (size_t i = len - 1; i > 0; i--) {
    seed = deterministic_rand(seed);
    size_t j = seed % (i + 1);

    // Swap positions i and j
    char temp = s[i];
    s[i] = s[j];
    s[j] = temp;
  }
}

// Function to compute median permutation entropy
double shell_rpe_permutation_entropy(const char *s, int n_perms, int n) {
  if ((n_perms <= 0) || ((n != 1) && (n != 2)))
    return NAN;
  size_t length = strlen(s);
  /* Unigram entropy depends only on character frequencies, which every
   * permutation preserves: all permuted entropies equal the original. */
  if (n == 1 || length < 12)
    return shell_rpe_ngram_entropy(s, n);

  if ((size_t)n_perms > SIZE_MAX / sizeof(double))
    return NAN;
  double *entropies = malloc((size_t)n_perms * sizeof(*entropies));
  char *perm = malloc(length + 1);
  if (!entropies || !perm) {
    free(entropies);
    free(perm);
    return NAN;
  }

  for (int i = 0; i < n_perms; i++) {
    memcpy(perm, s, length + 1);
    fixed_permute_string(perm, i);
    entropies[i] = shell_rpe_ngram_entropy(perm, n);
  }

  // Sort entropies to find median
  for (int i = 0; i < n_perms - 1; i++) {
    for (int j = i + 1; j < n_perms; j++) {
      if (entropies[i] > entropies[j]) {
        double temp = entropies[i];
        entropies[i] = entropies[j];
        entropies[j] = temp;
      }
    }
  }

  double median = sorted_median(entropies, n_perms);
  free(entropies);
  free(perm);
  return median;
}

// Function to compute relative entropy ratio
double shell_rpe_relative_entropy_ratio(const char *s, int n_perms, int n) {
  if ((n_perms <= 0) || ((n != 1) && (n != 2)))
    return NAN;
  double H_original = shell_rpe_ngram_entropy(s, n);
  double H_permuted = shell_rpe_permutation_entropy(s, n_perms, n);
  if (H_permuted == 0.0) {
    return 2.0; /* A zero permuted entropy would divide by zero; defined as 2.
                 */
  }
  return H_original / H_permuted;
}
