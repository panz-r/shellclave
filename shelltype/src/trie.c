#define _GNU_SOURCE

/*
 * trie.c - Normalised Command Trie (NCT) with typed wildcards.
 *
 * Each node stores a token type (literal or wildcard). Suggestions use
 * the join of all observed types at each position for precise generalisation.
 */

#include "normalize_internal.h"
#include "shell_netstring.h"
#include "shelltype.h"
#include "trie_internal.h"

#include "shell_ascii.h"
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "alloc.h"
#include "crc32.h"
#include "io.h"
#include "metadata.h"
#include "netpattern.h"
#include "pattern_internal.h"
#include "read_line.h"

/* --- NODE HELPERS --- */

static st_node_t *node_new(const char *token, size_t token_length,
                           st_token_type_t type) {
  st_node_t *node = calloc(1, sizeof(st_node_t));
  if (!node)
    return NULL;

  node->token = malloc(token_length + 1);
  if (!node->token) {
    free(node);
    return NULL;
  }
  memcpy(node->token, token, token_length);
  node->token[token_length] = '\0';
  node->token_length = token_length;

  node->type = type;
  node->count = 0;
  node->observed_types = 0;
  node->children = NULL;
  node->num_children = 0;
  node->children_capacity = 0;
  node->metadata_observations = 0;
  node->common_metadata = ST_META_NONE;
  node->metadata_mixed = false;

  return node;
}

static void node_free(st_node_t *node) {
  if (!node)
    return;
  for (size_t i = 0; i < node->num_children; i++) {
    node_free(node->children[i]);
  }
  free(node->children);
  free(node->token);
  free(node);
}

static bool node_ensure_capacity(st_node_t *node, size_t needed) {
  if (node->children_capacity >= needed)
    return true;
  size_t new_cap = node->children_capacity == 0 ? ST_INITIAL_CHILDREN_CAP
                                                : node->children_capacity * 2;
  while (new_cap < needed)
    new_cap *= 2;
  st_node_t **new_children =
      realloc(node->children, new_cap * sizeof(st_node_t *));
  if (!new_children)
    return false;
  node->children = new_children;
  node->children_capacity = new_cap;
  return true;
}

/* Find child by token text (for literals) or by type (for wildcards) */
static st_node_t *node_find_child(st_node_t *node, const char *token,
                                  size_t token_length, st_token_type_t type) {
  for (size_t i = 0; i < node->num_children; i++) {
    st_node_t *child = node->children[i];
    if (child->type == ST_TYPE_LITERAL && type == ST_TYPE_LITERAL) {
      if (child->token_length == token_length &&
          memcmp(child->token, token, token_length) == 0)
        return child;
    } else if (child->type == type) {
      return child;
    }
  }
  return NULL;
}

/* --- TRIE INSERTION --- */

static st_error_t trie_insert_with_count(st_node_t *root, st_token_t *tokens,
                                         size_t count, uint32_t increment) {
  if (increment > UINT32_MAX - root->count)
    return ST_ERR_LIMIT;
  st_node_t *current = root;
  for (size_t i = 0; i < count; i++) {
    size_t token_length = tokens[i].text_length;
    if (token_length == 0 && tokens[i].text[0] != '\0')
      token_length = strlen(tokens[i].text);
    st_node_t *child =
        node_find_child(current, tokens[i].text, token_length, tokens[i].type);
    if (!child)
      break;
    if (increment > UINT32_MAX - child->count)
      return ST_ERR_LIMIT;
    current = child;
  }

  st_node_t *path[ST_MAX_CMD_TOKENS + 1] = {root};
  uint64_t old_observed[ST_MAX_CMD_TOKENS] = {0};
  uint32_t old_metadata_observations[ST_MAX_CMD_TOKENS] = {0};
  uint16_t old_common_metadata[ST_MAX_CMD_TOKENS] = {0};
  bool old_metadata_mixed[ST_MAX_CMD_TOKENS] = {false};
  size_t path_count = 1;
  size_t created_index = SIZE_MAX;
  current = root;
  current->count += increment;

  for (size_t i = 0; i < count; i++) {
    size_t token_length = tokens[i].text_length;
    if (token_length == 0 && tokens[i].text[0] != '\0')
      token_length = strlen(tokens[i].text);
    st_node_t *child =
        node_find_child(current, tokens[i].text, token_length, tokens[i].type);
    if (!child) {
      if (!node_ensure_capacity(current, current->num_children + 1))
        goto memory_failure;
      const char *tok_str = (tokens[i].type == ST_TYPE_LITERAL)
                                ? tokens[i].text
                                : st_type_symbol[tokens[i].type];
      size_t stored_length =
          tokens[i].type == ST_TYPE_LITERAL ? token_length : strlen(tok_str);
      child = node_new(tok_str, stored_length, tokens[i].type);
      if (!child)
        goto memory_failure;
      current->children[current->num_children++] = child;
      if (created_index == SIZE_MAX)
        created_index = i;
    }

    path[path_count++] = child;
    child->count += increment;
    old_observed[i] = child->observed_types;
    old_metadata_observations[i] = child->metadata_observations;
    old_common_metadata[i] = child->common_metadata;
    old_metadata_mixed[i] = child->metadata_mixed;
    /* Track observed types at this position */
    if (tokens[i].type != ST_TYPE_LITERAL) {
      child->observed_types |= (1ULL << tokens[i].type);
      st_metadata_id_t observed =
          st_metadata_value_id(tokens[i].type, tokens[i].text, token_length);
      if (increment > UINT32_MAX - child->metadata_observations)
        goto limit_failure;
      if (child->metadata_observations == 0 && observed != ST_META_NONE) {
        child->common_metadata = (uint16_t)observed;
      } else if (observed == ST_META_NONE ||
                 child->common_metadata != (uint16_t)observed) {
        child->metadata_mixed = true;
      }
      child->metadata_observations += increment;
    }
    current = child;
  }
  return ST_OK;

limit_failure:
  for (size_t i = 0; i < path_count; i++)
    path[i]->count -= increment;
  {
    size_t existing_tokens =
        created_index == SIZE_MAX ? path_count - 1 : created_index;
    for (size_t i = 0; i < existing_tokens; i++) {
      st_node_t *node = path[i + 1];
      node->observed_types = old_observed[i];
      node->metadata_observations = old_metadata_observations[i];
      node->common_metadata = old_common_metadata[i];
      node->metadata_mixed = old_metadata_mixed[i];
    }
  }
  if (created_index != SIZE_MAX) {
    st_node_t *parent = path[created_index];
    parent->num_children--;
    node_free(path[created_index + 1]);
  }
  return ST_ERR_LIMIT;

memory_failure:
  for (size_t i = 0; i < path_count; i++)
    path[i]->count -= increment;
  size_t existing_tokens =
      created_index == SIZE_MAX ? path_count - 1 : created_index;
  for (size_t i = 0; i < existing_tokens; i++) {
    st_node_t *node = path[i + 1];
    node->observed_types = old_observed[i];
    node->metadata_observations = old_metadata_observations[i];
    node->common_metadata = old_common_metadata[i];
    node->metadata_mixed = old_metadata_mixed[i];
  }
  if (created_index != SIZE_MAX) {
    st_node_t *parent = path[created_index];
    st_node_t *created = path[created_index + 1];
    assert(parent->num_children > 0 &&
           parent->children[parent->num_children - 1] == created);
    parent->num_children--;
    node_free(created);
  }
  return ST_ERR_MEMORY;
}

static st_error_t learner_insert_atomic(st_learner_t *learner,
                                        st_token_t *tokens, size_t count) {
  if (learner->trie.total_commands == UINT32_MAX)
    return ST_ERR_LIMIT;
  st_error_t err = trie_insert_with_count(learner->trie.root, tokens, count, 1);
  if (err == ST_OK)
    learner->trie.total_commands++;
  return err;
}

static bool learner_tokens_valid(const st_token_t *tokens, size_t count) {
  if (!tokens || count == 0 || count > ST_MAX_CMD_TOKENS)
    return false;
  for (size_t i = 0; i < count; i++) {
    if (!tokens[i].text || tokens[i].type < ST_TYPE_LITERAL ||
        tokens[i].type >= ST_TYPE_COUNT ||
        (tokens[i].text_length != 0
             ? tokens[i].text_length
             : strlen(tokens[i].text)) >= ST_MAX_TOKEN_LEN)
      return false;
  }
  return true;
}

/* --- PUBLIC API – LIFECYCLE --- */

static bool learner_config_valid(const st_learner_config_t *config) {
  return config->min_confidence >= 0.0 && config->min_confidence <= 1.0;
}

void st_learner_config_default(st_learner_config_t *config) {
  if (!config)
    return;
  *config = (st_learner_config_t){
      .min_support = ST_DEFAULT_MIN_SUPPORT,
      .min_confidence = ST_DEFAULT_MIN_CONFIDENCE,
      .max_suggestions = ST_DEFAULT_MAX_SUGGESTIONS,
  };
}

st_learner_t *st_learner_new(const st_learner_config_t *config) {
  st_learner_config_t defaults;
  st_learner_config_default(&defaults);
  if (!config)
    config = &defaults;
  st_learner_config_t selected = *config;
  if (!learner_config_valid(&selected))
    return NULL;
  st_learner_t *learner = calloc(1, sizeof(st_learner_t));
  if (!learner)
    return NULL;

  learner->trie.root = node_new("", 0, ST_TYPE_LITERAL);
  if (!learner->trie.root) {
    free(learner);
    return NULL;
  }

  learner->trie.total_commands = 0;
  learner->config = selected;
  learner->blacklist = NULL;
  learner->blacklist_count = 0;
  learner->blacklist_capacity = 0;

  return learner;
}

st_error_t st_learner_get_config(const st_learner_t *learner,
                                 st_learner_config_t *config) {
  *config = learner->config;
  return ST_OK;
}

st_error_t st_learner_set_config(st_learner_t *learner,
                                 const st_learner_config_t *config) {
  if (!learner_config_valid(config))
    return ST_ERR_INVALID;
  learner->config = *config;
  return ST_OK;
}

void st_learner_get_stats(const st_learner_t *learner,
                          st_learner_stats_t *stats) {
  *stats = (st_learner_stats_t){0};

  stats->command_count = learner->trie.total_commands;
  stats->blacklist_count = learner->blacklist_count;
}

void st_learner_free(st_learner_t *learner) {
  if (!learner)
    return;
  node_free(learner->trie.root);
  for (size_t i = 0; i < learner->blacklist_count; i++)
    st_netpattern_free(&learner->blacklist[i]);
  free(learner->blacklist);
  free(learner);
}

/* --- PUBLIC API – FEED --- */

st_error_t st_learner_feed_netargv_view(st_learner_t *learner,
                                        st_netargv_view_t netargv) {
  if (((!netargv.data) && (netargv.length != 0)) || (netargv.length == 0))
    return ST_ERR_INVALID;

  st_token_scratch_t scratch;
  st_error_t err = st_netargv_classify_scratch_view(netargv, &scratch);
  if (err != ST_OK)
    return err;
  if (!learner_tokens_valid(scratch.tokens, scratch.count))
    return ST_ERR_INVALID;
  return learner_insert_atomic(learner, scratch.tokens, scratch.count);
}

st_error_t st_learner_feed_tokens(st_learner_t *learner,
                                  const st_token_array_t *typed) {
  if (!learner_tokens_valid(typed->tokens, typed->count))
    return ST_ERR_INVALID;
  return learner_insert_atomic(learner, typed->tokens, typed->count);
}

/* --- PUBLIC API – SUGGESTIONS --- */

typedef struct {
  st_netpattern_t pattern;
  uint32_t count;
  double confidence;
  /* Token position whose preceding prefix defines the divergence scope. */
  size_t confidence_depth;
} st_candidate_t;

typedef struct {
  st_candidate_t *candidates;
  size_t count;
  size_t capacity;
  uint32_t min_support;
  double min_confidence;
  const st_learner_t *learner;
  bool failed;
} dfs_ctx_t;

static bool dfs_ctx_ensure(dfs_ctx_t *ctx) {
  if (ctx->capacity >= ctx->count + 1)
    return true;
  size_t new_cap = ctx->capacity == 0 ? 64 : ctx->capacity * 2;
  st_candidate_t *new_arr =
      realloc(ctx->candidates, new_cap * sizeof(st_candidate_t));
  if (!new_arr)
    return false;
  ctx->candidates = new_arr;
  ctx->capacity = new_cap;
  return true;
}

static const char *node_suggestion_token(const st_node_t *node,
                                         st_token_type_t type,
                                         char buffer[32]) {
  snprintf(buffer, 32, "%s", st_type_symbol[type]);
  if (node && node->metadata_observations >= 2 && !node->metadata_mixed &&
      node->common_metadata != ST_META_NONE &&
      st_type_supports_metadata(type) && type != ST_TYPE_SEMVER) {
    const st_metadata_entry_t *common = NULL;
    for (size_t i = 0;
         i < sizeof(st_metadata_entries) / sizeof(st_metadata_entries[0]); i++)
      if (st_metadata_entries[i].id ==
          (st_metadata_id_t)node->common_metadata) {
        common = &st_metadata_entries[i];
        break;
      }
    if (common && common->type == type)
      snprintf(buffer, 32, "%s.%s", st_type_symbol[type], common->name);
  }
  return buffer;
}

typedef struct {
  st_candidate_t *items;
  size_t count;
  size_t capacity;
} candidate_list_t;

typedef struct {
  st_candidate_t suffix;
  const st_node_t *child;
} branch_candidate_t;

static void candidate_list_free(candidate_list_t *list) {
  for (size_t i = 0; i < list->count; i++)
    st_netpattern_free(&list->items[i].pattern);
  free(list->items);
  memset(list, 0, sizeof(*list));
}

static bool candidate_list_append(candidate_list_t *list,
                                  st_candidate_t candidate) {
  if (list->count == list->capacity) {
    size_t capacity = list->capacity == 0 ? 4 : list->capacity * 2;
    if (capacity < list->capacity || capacity > SIZE_MAX / sizeof(*list->items))
      return false;
    st_candidate_t *grown =
        realloc(list->items, capacity * sizeof(*list->items));
    if (!grown)
      return false;
    list->items = grown;
    list->capacity = capacity;
  }
  list->items[list->count++] = candidate;
  return true;
}

static uint32_t node_terminal_count(const st_node_t *node) {
  uint64_t continued = 0;
  for (size_t i = 0; i < node->num_children; i++)
    continued += node->children[i]->count;
  assert(continued <= node->count);
  return node->count - (uint32_t)continued;
}

static int compare_branch_candidates(const void *left, const void *right) {
  const branch_candidate_t *a = left;
  const branch_candidate_t *b = right;
  int suffix = st_netpattern_compare_view(
      (st_netpattern_view_t){.data = a->suffix.pattern.data,
                             .length = a->suffix.pattern.length},
      (st_netpattern_view_t){.data = b->suffix.pattern.data,
                             .length = b->suffix.pattern.length});
  if (suffix != 0)
    return suffix;
  if (a->child->type != b->child->type)
    return a->child->type < b->child->type ? -1 : 1;
  size_t shared = a->child->token_length < b->child->token_length
                      ? a->child->token_length
                      : b->child->token_length;
  int token = shared ? memcmp(a->child->token, b->child->token, shared) : 0;
  return token                                             ? token
         : a->child->token_length > b->child->token_length ? 1
         : a->child->token_length < b->child->token_length ? -1
                                                           : 0;
}

static bool append_prefixed(candidate_list_t *output,
                            const branch_candidate_t *branch, const char *token,
                            size_t token_length, st_token_type_t type,
                            double confidence, bool local_confidence) {
  st_token_t typed = {.text = token, .text_length = token_length, .type = type};
  st_netpattern_t prefix = {0};
  if (st_netpattern_encode_owned(&typed, 1, &prefix) != ST_OK)
    return false;
  if (prefix.length >= ST_MAX_NETPATTERN_LEN ||
      branch->suffix.pattern.length >= ST_MAX_NETPATTERN_LEN - prefix.length) {
    st_netpattern_free(&prefix);
    return true;
  }
  size_t length = prefix.length + branch->suffix.pattern.length;
  char *pattern = malloc(length + 1);
  if (!pattern) {
    st_netpattern_free(&prefix);
    return false;
  }
  size_t encoded_length = prefix.length;
  memcpy(pattern, prefix.data, encoded_length);
  st_netpattern_free(&prefix);
  memcpy(pattern + encoded_length, branch->suffix.pattern.data,
         branch->suffix.pattern.length);
  pattern[length] = '\0';
  st_candidate_t candidate = {
      .pattern = {.data = pattern, .length = length},
      .count = branch->suffix.count,
      .confidence = confidence,
      .confidence_depth =
          local_confidence ? 0 : branch->suffix.confidence_depth + 1};
  if (!candidate_list_append(output, candidate)) {
    st_netpattern_free(&candidate.pattern);
    return false;
  }
  return true;
}

static bool append_compound_prefixed(candidate_list_t *output,
                                     const branch_candidate_t *branch,
                                     const char *prefix, size_t prefix_length,
                                     st_token_type_t capture_type,
                                     double confidence) {
  st_token_t typed = {.text = (char *)prefix,
                      .type = ST_TYPE_LITERAL,
                      .compound = true,
                      .prefix = (char *)prefix,
                      .prefix_length = prefix_length,
                      .capture = (char *)st_type_symbol[capture_type],
                      .suffix = "",
                      .capture_type = capture_type};
  st_netpattern_t encoded_prefix = {0};
  if (st_netpattern_encode_owned(&typed, 1, &encoded_prefix) != ST_OK)
    return false;
  if (encoded_prefix.length >= ST_MAX_NETPATTERN_LEN ||
      branch->suffix.pattern.length >=
          ST_MAX_NETPATTERN_LEN - encoded_prefix.length) {
    st_netpattern_free(&encoded_prefix);
    return true;
  }
  size_t length = encoded_prefix.length + branch->suffix.pattern.length;
  char *pattern = malloc(length + 1);
  if (!pattern) {
    st_netpattern_free(&encoded_prefix);
    return false;
  }
  size_t encoded_length = encoded_prefix.length;
  memcpy(pattern, encoded_prefix.data, encoded_length);
  st_netpattern_free(&encoded_prefix);
  memcpy(pattern + encoded_length, branch->suffix.pattern.data,
         branch->suffix.pattern.length);
  pattern[length] = '\0';
  st_candidate_t candidate = {.pattern = {.data = pattern, .length = length},
                              .count = branch->suffix.count,
                              .confidence = confidence};
  if (!candidate_list_append(output, candidate)) {
    st_netpattern_free(&candidate.pattern);
    return false;
  }
  return true;
}

static bool option_capture(const char *token, size_t token_length,
                           size_t *prefix_length,
                           st_token_type_t *capture_type) {
  if (!token || token_length < 4 || token[0] != '-' || token[1] != '-' ||
      memchr(token, '\0', token_length) != NULL)
    return false;
  const char *equals = memchr(token + 2, '=', token_length - 2);
  if (!equals || equals == token + 2 ||
      (size_t)(equals - token + 1) == token_length)
    return false;
  st_token_type_t type = st_token_classify(
      equals + 1, token_length - (size_t)(equals + 1 - token));
  if (type == ST_TYPE_LITERAL)
    return false;
  *prefix_length = (size_t)(equals - token + 1);
  *capture_type = type;
  return true;
}

/* node is a live trie node; output is an initialized empty candidate list.
 * Return complete terminal continuations following node. Each returned
 * pattern is empty only when a command terminates at node itself. Only the
 * actual root protects the command position from literal generalization;
 * empty and NUL-leading argument values are ordinary non-root nodes. */
static SHELL_NONNULL(1, 2) bool collect_complete_continuations(
    const st_node_t *node, candidate_list_t *output, bool command_position) {
  uint32_t terminal = node_terminal_count(node);
  if (terminal != 0) {
    char *empty = malloc(1);
    if (empty)
      empty[0] = '\0';
    st_candidate_t candidate = {.pattern = {.data = empty, .length = 0},
                                .count = terminal,
                                .confidence = 1.0};
    if (!empty || !candidate_list_append(output, candidate)) {
      st_netpattern_free(&candidate.pattern);
      return false;
    }
  }

  branch_candidate_t *branches = NULL;
  size_t branch_count = 0;
  size_t branch_capacity = 0;
  for (size_t child_index = 0; child_index < node->num_children;
       child_index++) {
    const st_node_t *child = node->children[child_index];
    candidate_list_t suffixes = {0};
    if (!collect_complete_continuations(child, &suffixes, false)) {
      candidate_list_free(&suffixes);
      goto failure;
    }
    if (suffixes.count > SIZE_MAX - branch_count)
      goto suffix_failure;
    size_t needed = branch_count + suffixes.count;
    if (needed > branch_capacity) {
      size_t capacity = branch_capacity == 0 ? 8 : branch_capacity;
      while (capacity < needed) {
        if (capacity > SIZE_MAX / 2)
          goto suffix_failure;
        capacity *= 2;
      }
      if (capacity > SIZE_MAX / sizeof(*branches))
        goto suffix_failure;
      branch_candidate_t *grown =
          realloc(branches, capacity * sizeof(*branches));
      if (!grown)
        goto suffix_failure;
      branches = grown;
      branch_capacity = capacity;
    }
    for (size_t i = 0; i < suffixes.count; i++)
      branches[branch_count++] = (branch_candidate_t){suffixes.items[i], child};
    free(suffixes.items);
    continue;

  suffix_failure:
    candidate_list_free(&suffixes);
    goto failure;
  }

  if (branch_count > 1)
    qsort(branches, branch_count, sizeof(*branches), compare_branch_candidates);
  for (size_t begin = 0; begin < branch_count;) {
    size_t end = begin + 1;
    while (end < branch_count &&
           st_netpattern_compare_view(
               (st_netpattern_view_t){
                   .data = branches[begin].suffix.pattern.data,
                   .length = branches[begin].suffix.pattern.length},
               (st_netpattern_view_t){
                   .data = branches[end].suffix.pattern.data,
                   .length = branches[end].suffix.pattern.length}) == 0)
      end++;

    size_t literal_count = 0;
    size_t typed_count = 0;
    uint64_t group_total = 0;
    uint64_t typed_total = 0;
    st_token_type_t joined = ST_TYPE_COUNT;
    const branch_candidate_t *dominant = NULL;
    for (size_t i = begin; i < end; i++) {
      const st_node_t *child = branches[i].child;
      group_total += branches[i].suffix.count;
      if (child->type == ST_TYPE_LITERAL) {
        literal_count++;
        continue;
      }
      typed_count++;
      typed_total += branches[i].suffix.count;
      joined =
          joined == ST_TYPE_COUNT ? child->type : st_join(joined, child->type);
      if (!dominant || branches[i].suffix.count > dominant->suffix.count ||
          (branches[i].suffix.count == dominant->suffix.count &&
           child->type < dominant->child->type))
        dominant = &branches[i];
    }

    bool compound_group = literal_count >= 2 && typed_count == 0 &&
                          !command_position && group_total <= UINT32_MAX;
    size_t compound_prefix_length = 0;
    st_token_type_t compound_type = ST_TYPE_COUNT;
    const char *compound_source = NULL;
    if (compound_group) {
      for (size_t i = begin; i < end; i++) {
        const st_node_t *child = branches[i].child;
        size_t prefix_length = 0;
        st_token_type_t capture_type = ST_TYPE_LITERAL;
        if (child->type != ST_TYPE_LITERAL ||
            !option_capture(child->token, child->token_length, &prefix_length,
                            &capture_type)) {
          compound_group = false;
          break;
        }
        if (!compound_source) {
          compound_source = child->token;
          compound_prefix_length = prefix_length;
          compound_type = capture_type;
        } else if (prefix_length != compound_prefix_length ||
                   memcmp(compound_source, child->token, prefix_length) != 0) {
          compound_group = false;
          break;
        } else {
          compound_type = st_join(compound_type, capture_type);
        }
      }
      if (compound_type == ST_TYPE_LITERAL || compound_type == ST_TYPE_COUNT)
        compound_group = false;
    }
    if (compound_group) {
      char prefix[ST_MAX_TOKEN_LEN];
      memcpy(prefix, compound_source, compound_prefix_length);
      prefix[compound_prefix_length] = '\0';
      branch_candidate_t aggregate = {
          .suffix = {.pattern = branches[begin].suffix.pattern,
                     .count = (uint32_t)group_total,
                     .confidence = (double)group_total / (double)node->count},
          .child = branches[begin].child,
      };
      if (!append_compound_prefixed(output, &aggregate, prefix,
                                    compound_prefix_length, compound_type,
                                    aggregate.suffix.confidence))
        goto failure;
    } else if (literal_count >= 2 && !command_position &&
               group_total <= UINT32_MAX) {
      branch_candidate_t aggregate = {
          .suffix = {.pattern = branches[begin].suffix.pattern,
                     .count = (uint32_t)group_total,
                     .confidence = (double)group_total / (double)node->count},
          .child = branches[begin].child,
      };
      if (!append_prefixed(output, &aggregate, "*", 1, ST_TYPE_ANY,
                           aggregate.suffix.confidence, true))
        goto failure;
    } else {
      for (size_t i = begin; i < end; i++) {
        const st_node_t *child = branches[i].child;
        if (child->type != ST_TYPE_LITERAL)
          continue;
        double confidence =
            branches[i].suffix.pattern.length == 0
                ? (double)branches[i].suffix.count / (double)node->count
                : branches[i].suffix.confidence;
        if (!append_prefixed(output, &branches[i], child->token,
                             child->token_length, ST_TYPE_LITERAL, confidence,
                             branches[i].suffix.pattern.length == 0))
          goto failure;
      }
    }

    if (literal_count >= 2 && !command_position) {
      begin = end;
      continue;
    }
    if (typed_count == 1 && dominant) {
      char token[32];
      node_suggestion_token(dominant->child, dominant->child->type, token);
      double confidence =
          dominant->suffix.pattern.length == 0
              ? (double)dominant->suffix.count / (double)node->count
              : dominant->suffix.confidence;
      if (!append_prefixed(output, dominant, token, strlen(token),
                           dominant->child->type, confidence,
                           dominant->suffix.pattern.length == 0))
        goto failure;
    } else if (typed_count >= 2 && dominant && typed_total <= UINT32_MAX) {
      st_token_type_t selected;
      const st_node_t *metadata_node = NULL;
      uint32_t support;
      if ((uint64_t)dominant->suffix.count * 10 >= typed_total * 7) {
        selected = dominant->child->type;
        support = dominant->suffix.count;
        metadata_node = dominant->child;
      } else {
        selected = joined;
        support = (uint32_t)typed_total;
      }
      char token[32];
      node_suggestion_token(metadata_node, selected, token);
      branch_candidate_t aggregate = {
          .suffix = {.pattern = branches[begin].suffix.pattern,
                     .count = support,
                     .confidence = (double)support / (double)node->count},
          .child = dominant->child,
      };
      if (!append_prefixed(output, &aggregate, token, strlen(token), selected,
                           aggregate.suffix.confidence, true))
        goto failure;
    }
    begin = end;
  }

  for (size_t i = 0; i < branch_count; i++)
    st_netpattern_free(&branches[i].suffix.pattern);
  free(branches);
  return true;

failure:
  for (size_t i = 0; i < branch_count; i++)
    st_netpattern_free(&branches[i].suffix.pattern);
  free(branches);
  candidate_list_free(output);
  return false;
}

/* Candidate selection uses local evidence; accounting uses the complete
 * runtime predicate. Build one prefix index for all proposed rules and walk
 * matching (observation node, proposal prefix) pairs once. Literal lookup is
 * binary, including generated compound option prefixes; ordinary wildcard
 * alternatives are the closed vocabulary. No command history, reconstructed
 * argv, or per-rule root rescan.
 *
 * Type buckets deliberately discard concrete values. An exact literal or a
 * parameter matching only part of such a bucket is therefore indeterminate,
 * not zero support. A parameterized proposal has a simultaneously accounted
 * unparameterized fallback; publish it only when the precise count cannot be
 * established. Literal/compound ambiguity without sufficient retained bytes
 * cannot promise an exact count and is omitted. */
typedef struct {
  st_candidate_t candidate;
  st_token_array_t tokens;
  size_t terminal, scope, original;
  bool fallback;
} support_rule_t;

typedef struct {
  const st_token_t *token; /* Borrows an owned decoded proposal. */
  const st_metadata_entry_t *metadata;
  uint64_t literal_types;
  size_t parent, offset, literal_count, compound_count, child_count;
  uint32_t support, scope;
  bool support_unknown, scope_unknown;
} support_prefix_t;

typedef enum { SUPPORT_NO, SUPPORT_YES, SUPPORT_UNKNOWN } support_match_t;

#ifdef SHELLTYPE_TEST_ALLOCATOR
static _Thread_local size_t support_work;
size_t st_test_learner_support_work(void) { return support_work; }
#endif

static SHELL_NONNULL(1, 2) bool support_token_equal(const st_token_t *a,
                                                    const st_token_t *b) {
  return a->type == b->type && a->compound == b->compound &&
         a->text_length == b->text_length &&
         memcmp(a->text, b->text, a->text_length) == 0 &&
         (!a->compound ||
          (a->capture_type == b->capture_type &&
           a->prefix_length == b->prefix_length &&
           a->capture_length == b->capture_length &&
           a->suffix_length == b->suffix_length &&
           memcmp(a->prefix, b->prefix, a->prefix_length) == 0 &&
           memcmp(a->capture, b->capture, a->capture_length) == 0 &&
           memcmp(a->suffix, b->suffix, a->suffix_length) == 0));
}

static SHELL_NONNULL(1, 2) int support_rule_compare(const void *left,
                                                    const void *right) {
  const support_rule_t *a = *(support_rule_t *const *)left;
  const support_rule_t *b = *(support_rule_t *const *)right;
  return st_netpattern_compare_view(
      (st_netpattern_view_t){a->candidate.pattern.data,
                             a->candidate.pattern.length},
      (st_netpattern_view_t){b->candidate.pattern.data,
                             b->candidate.pattern.length});
}

/* A fallback removes only value-discriminating closed parameters, never
 * type-wide labels, affixes, literals, or the selected wildcard type.
 * Input tokens are valid
 * decoded canonical proposals and remain immutable; fallback is an empty
 * owned output, left empty if no parameter needs removal. */
static SHELL_NONNULL(1, 2) bool support_fallback(const st_token_array_t *tokens,
                                                 st_netpattern_t *fallback) {
  st_token_t plain[ST_MAX_CMD_TOKENS];
  bool changed = false;
  for (size_t i = 0; i < tokens->count; i++) {
    plain[i] = tokens->tokens[i];
    st_token_t *token = &plain[i];
    st_token_type_t type = token->compound ? token->capture_type : token->type;
    if (type == ST_TYPE_LITERAL)
      continue;
    const char *text = token->compound ? token->capture : token->text;
    size_t length =
        token->compound ? token->capture_length : token->text_length;
    const st_metadata_entry_t *metadata =
        st_wildcard_metadata_span(text, length, type);
    if (!metadata || !st_metadata_requires_value(metadata))
      continue;
    changed = true;
    if (token->compound) {
      token->capture = st_type_symbol[type];
      token->capture_length = strlen(token->capture);
    } else {
      token->text = st_type_symbol[type];
      token->text_length = strlen(token->text);
    }
  }
  return !changed ||
         st_netpattern_encode_owned(plain, tokens->count, fallback) == ST_OK;
}

static SHELL_NONNULL(1, 2) support_match_t
    support_prefix_match(const support_prefix_t *prefix,
                         const st_node_t *node) {
#ifdef SHELLTYPE_TEST_ALLOCATOR
  support_work++;
#endif
  const st_token_t *token = prefix->token;
  if (token->compound) {
    if (node->type != ST_TYPE_LITERAL)
      return SUPPORT_UNKNOWN;
    /* The option-prefix index already matched the complete literal affix;
     * generated learner compounds have no suffix. Borrow the capture directly.
     */
    const char *capture = node->token + token->prefix_length;
    size_t length = node->token_length - token->prefix_length;
    return st_pattern_wildcard_matches(
               capture, length, st_token_classify(capture, length),
               token->capture, token->capture_length, token->capture_type)
               ? SUPPORT_YES
               : SUPPORT_NO;
  }
  if (token->type == ST_TYPE_LITERAL) {
    if (node->type != ST_TYPE_LITERAL)
      return prefix->literal_types & (UINT64_C(1) << node->type)
                 ? SUPPORT_UNKNOWN
                 : SUPPORT_NO;
    return node->token_length == token->text_length &&
                   memcmp(node->token, token->text, token->text_length) == 0
               ? SUPPORT_YES
               : SUPPORT_NO;
  }
  if (!st_runtime_type_matches(node->type, token->type))
    return SUPPORT_NO;
  const st_metadata_entry_t *metadata = prefix->metadata;
  if (!metadata)
    return SUPPORT_YES;
  if (node->type != token->type)
    return SUPPORT_NO;
  if (!st_metadata_requires_value(metadata))
    return SUPPORT_YES;
  if (node->metadata_mixed)
    return SUPPORT_UNKNOWN;
  return node->common_metadata == metadata->id ? SUPPORT_YES : SUPPORT_NO;
}

/* Literal child slots are lexically sorted by the canonical proposal order. */
static SHELL_NONNULL(1, 2, 3) size_t
    support_literal_child(const support_prefix_t *prefixes,
                          support_prefix_t *const *children,
                          const st_node_t *node, size_t offset, size_t count) {
  size_t lo = 0, hi = count;
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2;
    const st_token_t *token = children[offset + mid]->token;
    size_t shared = node->token_length < token->text_length
                        ? node->token_length
                        : token->text_length;
    int order = memcmp(node->token, token->text, shared);
    if (!order)
      order = node->token_length < token->text_length
                  ? -1
                  : node->token_length != token->text_length;
    if (!order)
      return (size_t)(children[offset + mid] - prefixes);
    if (order < 0)
      hi = mid;
    else
      lo = mid + 1;
  }
  return SIZE_MAX;
}

/* Generated compounds have a --name= prefix ending at its first '=' and no
 * suffix. This is a construction invariant, not a caller-input check. Index
 * distinct option names so literal observations never scan all compounds. */
static SHELL_NONNULL(1, 3) int support_prefix_order(const char *left,
                                                    size_t left_length,
                                                    const char *right,
                                                    size_t right_length) {
#ifdef SHELLTYPE_TEST_ALLOCATOR
  support_work++;
#endif
  size_t shared = left_length < right_length ? left_length : right_length;
  int order = memcmp(left, right, shared);
  return order                        ? order
         : left_length < right_length ? -1
                                      : left_length != right_length;
}

static SHELL_NONNULL(1, 2) int support_compound_compare(const void *left,
                                                        const void *right) {
  const st_token_t *a = (*(support_prefix_t *const *)left)->token;
  const st_token_t *b = (*(support_prefix_t *const *)right)->token;
  return support_prefix_order(a->prefix, a->prefix_length, b->prefix,
                              b->prefix_length);
}

static SHELL_NONNULL(1, 2) size_t
    support_compound_begin(support_prefix_t *const *children,
                           const st_node_t *node, size_t offset, size_t count,
                           size_t prefix_length) {
  size_t lo = 0, hi = count;
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2;
    const st_token_t *token = children[offset + mid]->token;
    if (support_prefix_order(token->prefix, token->prefix_length, node->token,
                             prefix_length) < 0)
      lo = mid + 1;
    else
      hi = mid;
  }
  return lo;
}

static SHELL_NONNULL(1, 2,
                     3) void support_walk(support_prefix_t *prefixes,
                                          support_prefix_t *const *children,
                                          const st_node_t *node, size_t current,
                                          bool unknown) {
  support_prefix_t *prefix = &prefixes[current];
  uint32_t terminal = node_terminal_count(node);
  prefix->scope += node->count;
  prefix->support += terminal;
  prefix->scope_unknown |= unknown && node->count != 0;
  prefix->support_unknown |= unknown && terminal != 0;
  for (size_t i = 0; i < node->num_children; i++) {
    const st_node_t *child = node->children[i];
    size_t begin = 0;
    if (child->type == ST_TYPE_LITERAL) {
      size_t exact = support_literal_child(
          prefixes, children, child, prefix->offset, prefix->literal_count);
      if (exact != SIZE_MAX)
        support_walk(prefixes, children, child, exact, unknown);
      begin = prefix->literal_count;
    }
    size_t compound_begin = prefix->child_count - prefix->compound_count;
    size_t end = compound_begin;
    for (size_t j = begin; j < end; j++) {
      size_t next = (size_t)(children[prefix->offset + j] - prefixes);
      support_match_t match = support_prefix_match(&prefixes[next], child);
      if (match != SUPPORT_NO)
        support_walk(prefixes, children, child, next,
                     unknown || match == SUPPORT_UNKNOWN);
    }
    if (prefix->compound_count == 0)
      continue;
    size_t selected_length = 0;
    if (child->type == ST_TYPE_LITERAL) {
      const char *equals = memchr(child->token, '=', child->token_length);
      if (!equals)
        continue;
      selected_length = (size_t)(equals - child->token) + 1;
      compound_begin += support_compound_begin(
          children, child, prefix->offset + compound_begin,
          prefix->compound_count, selected_length);
    }
    /* At most ST_TYPE_COUNT typed observation buckets exist at one prefix.
     * Their lost bytes require conservative compound accounting, but cannot
     * introduce a quadratic literal/compound cross product. */
    for (size_t j = compound_begin; j < prefix->child_count; j++) {
      size_t next = (size_t)(children[prefix->offset + j] - prefixes);
      const st_token_t *token = prefixes[next].token;
      if (child->type == ST_TYPE_LITERAL &&
          support_prefix_order(token->prefix, token->prefix_length,
                               child->token, selected_length) != 0)
        break;
      support_match_t match = support_prefix_match(&prefixes[next], child);
      if (match != SUPPORT_NO)
        support_walk(prefixes, children, child, next,
                     unknown || match == SUPPORT_UNKNOWN);
    }
  }
}

static SHELL_NONNULL(1,
                     2) bool account_candidate_support(const st_node_t *root,
                                                       candidate_list_t *list) {
  if (list->count == 0)
    return true;
  if (list->count > SIZE_MAX / 2 / sizeof(support_rule_t))
    return false;
  size_t capacity = list->count * 2, rule_count = 0, prefix_capacity = 1;
  support_rule_t *rules = calloc(capacity, sizeof(*rules));
  support_rule_t **order = NULL;
  support_prefix_t *prefixes = NULL;
  support_prefix_t **children = NULL;
  bool ok = false;
  if (!rules)
    return false;
  for (size_t i = 0; i < list->count; i++) {
    support_rule_t *rule = &rules[rule_count];
    rule->candidate = list->items[i];
    list->items[i].pattern = (st_netpattern_t){0};
    if (rule->candidate.pattern.length == 0) {
      st_netpattern_free(&rule->candidate.pattern);
      continue;
    }
    st_error_t error = st_netpattern_decode_view(
        (st_netpattern_view_t){rule->candidate.pattern.data,
                               rule->candidate.pattern.length},
        &rule->tokens);
    if (error != ST_OK) {
      st_netpattern_free(&rule->candidate.pattern);
      goto cleanup;
    }
    if (rule->tokens.tokens[0].type == ST_TYPE_ANY) {
      st_token_array_free(&rule->tokens);
      st_netpattern_free(&rule->candidate.pattern);
      continue;
    }
    size_t original = rule_count++;
    rule->original = original;
    support_rule_t *fallback = &rules[rule_count];
    if (!support_fallback(&rule->tokens, &fallback->candidate.pattern))
      goto cleanup;
    if (fallback->candidate.pattern.data) {
      fallback->fallback = true;
      fallback->original = original;
      fallback->candidate.confidence_depth = rule->candidate.confidence_depth;
      rule_count++;
      if (st_netpattern_decode_view(
              (st_netpattern_view_t){fallback->candidate.pattern.data,
                                     fallback->candidate.pattern.length},
              &fallback->tokens) != ST_OK)
        goto cleanup;
    }
  }
  list->count = 0;
  for (size_t i = 0; i < rule_count; i++) {
    if (rules[i].tokens.count > SIZE_MAX - prefix_capacity)
      goto cleanup;
    prefix_capacity += rules[i].tokens.count;
  }
  if (prefix_capacity > SIZE_MAX / sizeof(*prefixes) ||
      prefix_capacity > SIZE_MAX / sizeof(*children))
    goto cleanup;
  prefixes = calloc(prefix_capacity, sizeof(*prefixes));
  children = malloc(prefix_capacity * sizeof(*children));
  order = malloc(rule_count * sizeof(*order));
  if (!prefixes || !children || (rule_count && !order))
    goto cleanup;
  for (size_t i = 0; i < rule_count; i++)
    order[i] = &rules[i];
  if (rule_count > 1)
    qsort(order, rule_count, sizeof(*order), support_rule_compare);
  size_t prefix_count = 1, path[ST_MAX_CMD_TOKENS + 1] = {0};
  const st_token_array_t *previous = NULL;
  for (size_t i = 0; i < rule_count; i++) {
    support_rule_t *rule = order[i];
    size_t common = 0;
    while (previous && common < previous->count &&
           common < rule->tokens.count &&
           support_token_equal(&previous->tokens[common],
                               &rule->tokens.tokens[common]))
      common++;
    for (size_t pos = common; pos < rule->tokens.count; pos++) {
      const st_token_t *token = &rule->tokens.tokens[pos];
      size_t next = prefix_count++;
      prefixes[next].parent = path[pos];
      prefixes[next].token = token;
      support_prefix_t *parent = &prefixes[path[pos]];
      parent->child_count++;
      parent->compound_count += token->compound;
      if (!token->compound && token->type == ST_TYPE_LITERAL) {
        parent->literal_count++;
        prefixes[next].literal_types =
            st_pattern_literal_types(rule->tokens.tokens, pos);
      } else if (!token->compound) {
        prefixes[next].metadata = st_wildcard_metadata_span(
            token->text, token->text_length, token->type);
      }
      path[pos + 1] = next;
    }
    rule->terminal = path[rule->tokens.count];
    rule->scope = path[rule->candidate.confidence_depth];
    previous = &rule->tokens;
  }
  size_t offset = 0;
  for (size_t i = 0; i < prefix_count; i++) {
    prefixes[i].offset = offset;
    offset += prefixes[i].child_count;
  }
  /* Exact literals, closed wildcard predicates, then indexed compounds. */
  size_t *filled = calloc(prefix_count, sizeof(*filled));
  if (!filled)
    goto cleanup;
  for (size_t i = 1; i < prefix_count; i++) {
    size_t parent = prefixes[i].parent;
    if (!prefixes[i].token->compound &&
        prefixes[i].token->type == ST_TYPE_LITERAL)
      children[prefixes[parent].offset + filled[parent]++] = &prefixes[i];
  }
  for (size_t i = 1; i < prefix_count; i++) {
    size_t parent = prefixes[i].parent;
    if (!prefixes[i].token->compound &&
        prefixes[i].token->type != ST_TYPE_LITERAL)
      children[prefixes[parent].offset + filled[parent]++] = &prefixes[i];
  }
  for (size_t i = 1; i < prefix_count; i++) {
    size_t parent = prefixes[i].parent;
    if (prefixes[i].token->compound)
      children[prefixes[parent].offset + filled[parent]++] = &prefixes[i];
  }
  for (size_t i = 0; i < prefix_count; i++) {
    if (prefixes[i].compound_count > 1)
      qsort(children + prefixes[i].offset + prefixes[i].child_count -
                prefixes[i].compound_count,
            prefixes[i].compound_count, sizeof(*children),
            support_compound_compare);
  }
  free(filled);
  support_walk(prefixes, children, root, 0, false);
  for (size_t i = 0; i < rule_count; i++) {
    support_rule_t *rule = &rules[i];
    const support_prefix_t *terminal = &prefixes[rule->terminal];
    const support_prefix_t *scope = &prefixes[rule->scope];
    const support_rule_t *original = &rules[rule->original];
    bool precise_unknown = prefixes[original->terminal].support_unknown ||
                           prefixes[original->scope].scope_unknown;
    if (terminal->support_unknown || scope->scope_unknown ||
        scope->scope == 0 || (rule->fallback && !precise_unknown))
      continue;
    rule->candidate.count = terminal->support;
    rule->candidate.confidence = (double)terminal->support / scope->scope;
    if (!candidate_list_append(list, rule->candidate))
      goto cleanup;
    rule->candidate.pattern = (st_netpattern_t){0};
  }
  ok = true;
cleanup:
  for (size_t i = 0; i < rule_count; i++) {
    st_token_array_free(&rules[i].tokens);
    st_netpattern_free(&rules[i].candidate.pattern);
  }
  free(rules);
  free(prefixes);
  free(children);
  free(order);
  if (!ok)
    candidate_list_free(list);
  return ok;
}

static void collect_suggestions(st_learner_t *learner, dfs_ctx_t *ctx) {
  candidate_list_t complete = {0};
  if (!collect_complete_continuations(learner->trie.root, &complete, true) ||
      !account_candidate_support(learner->trie.root, &complete)) {
    candidate_list_free(&complete);
    ctx->failed = true;
    return;
  }
  for (size_t i = 0; i < complete.count; i++) {
    st_candidate_t candidate = complete.items[i];
    st_netpattern_view_t pattern = {.data = candidate.pattern.data,
                                    .length = candidate.pattern.length};
    if (candidate.count < ctx->min_support ||
        candidate.confidence < ctx->min_confidence ||
        st_learner_is_netpattern_blacklisted(ctx->learner, pattern)) {
      st_netpattern_free(&candidate.pattern);
      complete.items[i].pattern = (st_netpattern_t){0};
      continue;
    }
    if (!dfs_ctx_ensure(ctx)) {
      st_netpattern_free(&candidate.pattern);
      complete.items[i].pattern = (st_netpattern_t){0};
      ctx->failed = true;
      break;
    }
    ctx->candidates[ctx->count++] = candidate;
    complete.items[i].pattern = (st_netpattern_t){0};
  }
  if (ctx->failed)
    for (size_t i = 0; i < complete.count; i++)
      st_netpattern_free(&complete.items[i].pattern);
  free(complete.items);
}

static int compare_candidates(const void *a, const void *b) {
  const st_candidate_t *ca = (const st_candidate_t *)a;
  const st_candidate_t *cb = (const st_candidate_t *)b;
  if (ca->confidence > cb->confidence)
    return -1;
  if (ca->confidence < cb->confidence)
    return 1;
  if (ca->count > cb->count)
    return -1;
  if (ca->count < cb->count)
    return 1;
  return st_netpattern_compare_view(
      (st_netpattern_view_t){.data = ca->pattern.data,
                             .length = ca->pattern.length},
      (st_netpattern_view_t){.data = cb->pattern.data,
                             .length = cb->pattern.length});
}

static int compare_candidate_patterns(const void *a, const void *b) {
  const st_candidate_t *ca = (const st_candidate_t *)a;
  const st_candidate_t *cb = (const st_candidate_t *)b;
  int pattern_order = st_netpattern_compare_view(
      (st_netpattern_view_t){.data = ca->pattern.data,
                             .length = ca->pattern.length},
      (st_netpattern_view_t){.data = cb->pattern.data,
                             .length = cb->pattern.length});
  return pattern_order != 0 ? pattern_order : compare_candidates(a, b);
}

static size_t deduplicate(st_candidate_t *candidates, size_t count) {
  if (count <= 1)
    return count;
  size_t write = 1;
  for (size_t read = 1; read < count; read++) {
    if (st_netpattern_compare_view(
            (st_netpattern_view_t){.data = candidates[read].pattern.data,
                                   .length = candidates[read].pattern.length},
            (st_netpattern_view_t){
                .data = candidates[write - 1].pattern.data,
                .length = candidates[write - 1].pattern.length}) != 0) {
      if (write != read) {
        st_netpattern_free(&candidates[write].pattern);
        candidates[write] = candidates[read];
        candidates[read].pattern = (st_netpattern_t){0};
      }
      write++;
    } else {
      st_netpattern_free(&candidates[read].pattern);
    }
  }
  return write;
}

st_error_t st_learner_suggest_checked(st_learner_t *learner,
                                      st_suggestion_t **out_suggestions,
                                      size_t *out_count) {
  *out_suggestions = NULL;
  *out_count = 0;
#ifdef SHELLTYPE_TEST_ALLOCATOR
  support_work = 0;
#endif
  if (learner->config.max_suggestions == 0)
    return ST_OK;

  dfs_ctx_t ctx = {
      .candidates = NULL,
      .count = 0,
      .capacity = 0,
      .min_support = learner->config.min_support,
      .min_confidence = learner->config.min_confidence,
      .learner = learner,
  };

  collect_suggestions(learner, &ctx);

  if (ctx.failed) {
    for (size_t i = 0; i < ctx.count; i++)
      st_netpattern_free(&ctx.candidates[i].pattern);
    free(ctx.candidates);
    return ST_ERR_FAILED;
  }

  if (ctx.count == 0) {
    free(ctx.candidates);
    return ST_OK;
  }

  qsort(ctx.candidates, ctx.count, sizeof(st_candidate_t),
        compare_candidate_patterns);
  ctx.count = deduplicate(ctx.candidates, ctx.count);
  qsort(ctx.candidates, ctx.count, sizeof(st_candidate_t), compare_candidates);

  size_t result_count = ctx.count;
  if (result_count > learner->config.max_suggestions) {
    result_count = learner->config.max_suggestions;
  }
  if (result_count == 0) {
    for (size_t i = 0; i < ctx.count; i++)
      st_netpattern_free(&ctx.candidates[i].pattern);
    free(ctx.candidates);
    return ST_OK;
  }

  st_suggestion_t *result = calloc(result_count, sizeof(st_suggestion_t));
  if (!result) {
    for (size_t i = 0; i < ctx.count; i++)
      st_netpattern_free(&ctx.candidates[i].pattern);
    free(ctx.candidates);
    return ST_ERR_MEMORY;
  }

  for (size_t i = 0; i < result_count; i++) {
    result[i].pattern = ctx.candidates[i].pattern.data;
    result[i].pattern_length = ctx.candidates[i].pattern.length;
    result[i].count = ctx.candidates[i].count;
    result[i].confidence = ctx.candidates[i].confidence;
  }

  for (size_t i = result_count; i < ctx.count; i++) {
    st_netpattern_free(&ctx.candidates[i].pattern);
  }
  free(ctx.candidates);

  *out_suggestions = result;
  *out_count = result_count;
  return ST_OK;
}

st_suggestion_t *st_learner_suggest(st_learner_t *learner, size_t *out_count) {
  st_suggestion_t *suggestions = NULL;
  (void)st_learner_suggest_checked(learner, &suggestions, out_count);
  return suggestions;
}

void st_suggestion_list_free(st_suggestion_t *suggestions, size_t count) {
  if (!suggestions)
    return;
  for (size_t i = 0; i < count; i++)
    free(suggestions[i].pattern);
  free(suggestions);
}

/* --- PUBLIC API – BLACKLIST --- */

static bool blacklist_ensure(st_learner_t *learner) {
  if (learner->blacklist_capacity > learner->blacklist_count)
    return true;
  size_t new_cap =
      learner->blacklist_capacity == 0 ? 16 : learner->blacklist_capacity * 2;
  st_netpattern_t *new_arr =
      realloc(learner->blacklist, new_cap * sizeof(*new_arr));
  if (!new_arr)
    return false;
  learner->blacklist = new_arr;
  learner->blacklist_capacity = new_cap;
  return true;
}

st_error_t st_learner_blacklist_add_netpattern(st_learner_t *learner,
                                               st_netpattern_view_t pattern) {
  if ((!pattern.data) || (pattern.length == 0))
    return ST_ERR_INVALID;
  st_token_array_t decoded = {0};
  st_error_t decode_error = st_netpattern_decode_view(pattern, &decoded);
  st_token_array_free(&decoded);
  if (decode_error != ST_OK)
    return decode_error;
  if (st_learner_is_netpattern_blacklisted(learner, pattern))
    return ST_OK;
  if (!blacklist_ensure(learner))
    return ST_ERR_MEMORY;
  char *copy = malloc(pattern.length + 1);
  if (!copy)
    return ST_ERR_MEMORY;
  memcpy(copy, pattern.data, pattern.length);
  copy[pattern.length] = '\0';
  learner->blacklist[learner->blacklist_count++] =
      (st_netpattern_t){.data = copy, .length = pattern.length};
  return ST_OK;
}

bool st_learner_is_netpattern_blacklisted(const st_learner_t *learner,
                                          st_netpattern_view_t pattern) {
  if ((!pattern.data) || (pattern.length == 0))
    return false;
  for (size_t i = 0; i < learner->blacklist_count; i++) {
    if (learner->blacklist[i].length == pattern.length &&
        memcmp(learner->blacklist[i].data, pattern.data, pattern.length) == 0)
      return true;
  }
  return false;
}

/* --- PUBLIC API – SERIALISATION --- */

static SHELL_NONNULL(1, 2, 3) bool parse_u32_field(const char *text, char **end,
                                                   uint32_t *value) {
  if (!shell_ascii_digit((unsigned char)text[0]))
    return false;
  errno = 0;
  unsigned long parsed = strtoul(text, end, 10);
  if (errno == ERANGE || parsed > UINT32_MAX)
    return false;
  *value = (uint32_t)parsed;
  return true;
}

static SHELL_NONNULL(1) bool line_ends_here(const char *text) {
  /* text is in a successfully read, terminated line, after a matched header
   * or parsed field. The analyzer does not model the reader/string relation. */
#ifdef __clang_analyzer__
  __attribute__((suppress))
#endif
          return text[0] == '\0' ||
      (text[0] == '\n' && text[1] == '\0') ||
      (text[0] == '\r' && text[1] == '\n' && text[2] == '\0');
}

static const st_metadata_entry_t *metadata_by_id(uint16_t id) {
  for (size_t i = 0;
       i < sizeof(st_metadata_entries) / sizeof(st_metadata_entries[0]); i++)
    if (st_metadata_entries[i].id == (st_metadata_id_t)id)
      return &st_metadata_entries[i];
  return NULL;
}

/* expected is a constant header spelling without line-ending bytes. */
static SHELL_NONNULL(1, 2) bool line_equals(const char *line,
                                            const char *expected) {
  size_t length = strlen(expected);
  return strncmp(line, expected, length) == 0 && line_ends_here(line + length);
}

typedef struct {
  FILE *fp;
  st_error_t error;
  uint32_t next_id;
  uint32_t crc;
} learner_save_ctx_t;

static bool append_netstring_field(char *record, size_t capacity, size_t *used,
                                   const char *value, size_t length) {
  size_t written = 0;
  if (*used > capacity ||
      shell_netstring_write(record + *used, capacity - *used, value, length,
                            &written) != SHELL_NETSTRING_OK)
    return false;
  *used += written;
  return true;
}

static uint32_t count_saved_nodes(const st_node_t *node, bool *overflow) {
  if (!node || *overflow)
    return 0;
  uint64_t total = 1;
  for (size_t i = 0; i < node->num_children; i++)
    total += count_saved_nodes(node->children[i], overflow);
  if (total > UINT32_MAX) {
    *overflow = true;
    return 0;
  }
  return (uint32_t)total;
}

static void dfs_save_v4(st_node_t *node, uint32_t parent_id, size_t depth,
                        learner_save_ctx_t *ctx) {
  if (!node || ctx->error != ST_OK)
    return;
  if (depth > ST_MAX_CMD_TOKENS || ctx->next_id == UINT32_MAX) {
    ctx->error = ST_ERR_LIMIT;
    return;
  }

  uint32_t id = ctx->next_id++;
  const char *metadata = "-";
  if (node->metadata_mixed)
    metadata = "!";
  else if (node->common_metadata != ST_META_NONE) {
    const st_metadata_entry_t *entry = metadata_by_id(node->common_metadata);
    if (!entry || entry->type != node->type) {
      ctx->error = ST_ERR_FORMAT;
      return;
    }
    metadata = entry->name;
  }

  char kind = 'T';
  const char *token = "";
  if (node->type == ST_TYPE_LITERAL) {
    kind = 'L';
    token = node->token;
  }
  char id_text[16], parent_text[16], type_text[16], count_text[16];
  char observations_text[16], kind_text[2] = {kind, '\0'};
  snprintf(id_text, sizeof(id_text), "%u", id);
  snprintf(parent_text, sizeof(parent_text), "%u", parent_id);
  snprintf(type_text, sizeof(type_text), "%u", (unsigned)node->type);
  snprintf(count_text, sizeof(count_text), "%u", node->count);
  snprintf(observations_text, sizeof(observations_text), "%u",
           node->metadata_observations);
  char record[ST_MAX_TOKEN_LEN + 256] = {0};
  size_t used = 0;
  size_t token_length = node->type == ST_TYPE_LITERAL ? node->token_length : 0;
  if (!append_netstring_field(record, sizeof(record), &used, id_text,
                              strlen(id_text)) ||
      !append_netstring_field(record, sizeof(record), &used, parent_text,
                              strlen(parent_text)) ||
      !append_netstring_field(record, sizeof(record), &used, kind_text,
                              strlen(kind_text)) ||
      !append_netstring_field(record, sizeof(record), &used, type_text,
                              strlen(type_text)) ||
      !append_netstring_field(record, sizeof(record), &used, count_text,
                              strlen(count_text)) ||
      !append_netstring_field(record, sizeof(record), &used, metadata,
                              strlen(metadata)) ||
      !append_netstring_field(record, sizeof(record), &used, observations_text,
                              strlen(observations_text)) ||
      !append_netstring_field(record, sizeof(record), &used, token,
                              token_length)) {
    ctx->error = ST_ERR_LIMIT;
    return;
  }
  char prefix[32];
  size_t prefix_length = 0;
  if (shell_netstring_write_prefix(prefix, sizeof(prefix) - 1, used,
                                   &prefix_length) != SHELL_NETSTRING_OK) {
    ctx->error = ST_ERR_LIMIT;
    return;
  }
  if (fwrite(prefix, 1, prefix_length, ctx->fp) != prefix_length ||
      fwrite(record, 1, used, ctx->fp) != used ||
      fwrite(",\n", 1, 2, ctx->fp) != 2) {
    ctx->error = ST_ERR_IO;
    return;
  }
  ctx->crc = st_crc32_update(prefix, prefix_length, ctx->crc);
  ctx->crc = st_crc32_update(record, used, ctx->crc);
  ctx->crc = st_crc32_update(",\n", 2, ctx->crc);

  for (size_t i = 0; i < node->num_children; i++)
    dfs_save_v4(node->children[i], id, depth + 1, ctx);
}

static bool node_counts_valid(const st_node_t *node) {
  uint64_t child_total = 0;
  for (size_t i = 0; i < node->num_children; i++) {
    const st_node_t *child = node->children[i];
    if (child->count == 0 || child->count > node->count ||
        !node_counts_valid(child))
      return false;
    child_total += child->count;
  }
  return child_total <= node->count;
}

st_error_t st_learner_save(const st_learner_t *learner, const char *path) {
  st_atomic_output_t output;
  st_atomic_output_result_t begin = st_atomic_output_begin(path, &output);
  if (begin != ST_ATOMIC_OUTPUT_OK)
    return begin == ST_ATOMIC_OUTPUT_MEMORY ? ST_ERR_MEMORY : ST_ERR_IO;
  bool overflow = false;
  uint64_t node_total = 0;
  for (size_t i = 0; i < learner->trie.root->num_children; i++)
    node_total += count_saved_nodes(learner->trie.root->children[i], &overflow);
  if (overflow || node_total > UINT32_MAX) {
    st_atomic_output_discard(&output);
    return ST_ERR_LIMIT;
  }
  if (fprintf(output.stream,
              "# shelltype-learner v5\n# total-commands: %u\n# nodes: %u\n",
              learner->trie.total_commands, (unsigned)node_total) < 0) {
    st_atomic_output_discard(&output);
    return ST_ERR_IO;
  }
  learner_save_ctx_t ctx = {
      .fp = output.stream, .error = ST_OK, .next_id = 1, .crc = 0};
  for (size_t i = 0; i < learner->trie.root->num_children; i++)
    dfs_save_v4(learner->trie.root->children[i], 0, 1, &ctx);
  if (ctx.error == ST_OK && ctx.next_id - 1 != node_total)
    ctx.error = ST_ERR_FORMAT;
  if (ctx.error == ST_OK &&
      fprintf(output.stream, "# CRC32: %08x\n", ctx.crc) < 0)
    ctx.error = ST_ERR_IO;
  if (ctx.error == ST_OK) {
    if (st_atomic_output_commit(&output) != 0)
      ctx.error = ST_ERR_IO;
  } else {
    st_atomic_output_discard(&output);
  }
  return ctx.error;
}

static st_error_t read_outer_record(FILE *fp, unsigned char **payload,
                                    size_t *payload_length, uint32_t *crc) {
  *payload = NULL;
  *payload_length = 0;
  unsigned char *record = NULL;
  size_t record_length = 0;
  shell_netstring_status_t status = shell_netstring_read_stream(
      fp, ST_MAX_TOKEN_LEN + 288, &record, &record_length);
  if (status == SHELL_NETSTRING_ENOMEM)
    return ST_ERR_MEMORY;
  if (status == SHELL_NETSTRING_EIO)
    return ST_ERR_IO;
  if (status != SHELL_NETSTRING_OK)
    return status == SHELL_NETSTRING_EOVERFLOW ? ST_ERR_LIMIT : ST_ERR_FORMAT;
  shell_netstring_iter_t iter;
  shell_netstring_view_t view;
  if (shell_netstring_iter_init(&iter, record, record_length) !=
          SHELL_NETSTRING_OK ||
      shell_netstring_iter_next(&iter, &view) != SHELL_NETSTRING_OK ||
      view.record_length != record_length || view.payload_length == 0 ||
      view.payload_length >= ST_MAX_TOKEN_LEN + 256 || fgetc(fp) != '\n') {
    free(record);
    return ferror(fp) ? ST_ERR_IO : ST_ERR_FORMAT;
  }
  size_t prefix_length = record_length - view.payload_length - 1;
  *crc = st_crc32_update(record, prefix_length, *crc);
  *crc = st_crc32_update(view.payload, view.payload_length, *crc);
  *crc = st_crc32_update(",\n", 2, *crc);
  memmove(record, view.payload, view.payload_length);
  record[view.payload_length] = '\0';
  *payload = record;
  *payload_length = view.payload_length;
  return ST_OK;
}

/* Read the netstring that starts at *offset of record, which holds length
 * bytes with *offset <= length, and advance *offset past it. */
static SHELL_NONNULL(1, 3, 4) bool take_netstring_field(
    const char *record, size_t length, size_t *offset,
    shell_netstring_view_t *field) {
  shell_netstring_iter_t iter;
  if (shell_netstring_iter_init(&iter, record + *offset, length - *offset) !=
      SHELL_NETSTRING_OK)
    return false;
  shell_netstring_view_t view;
  if (shell_netstring_iter_next(&iter, &view) != SHELL_NETSTRING_OK)
    return false;
  *field = view;
  *offset += view.record_length;
  return true;
}

static bool field_equals(shell_netstring_view_t field, const char *text) {
  size_t length = strlen(text);
  return field.payload_length == length &&
         memcmp(field.payload, text, length) == 0;
}

static SHELL_NONNULL(2) bool parse_u32_view(shell_netstring_view_t field,
                                            uint32_t *value) {
  if (field.payload_length == 0 || field.payload_length >= 16)
    return false;
  uint32_t parsed = 0;
  for (size_t i = 0; i < field.payload_length; i++) {
    unsigned char c = field.payload[i];
    if (c < '0' || c > '9')
      return false;
    unsigned digit = c - '0';
    if (parsed > (UINT32_MAX - digit) / 10)
      return false;
    parsed = parsed * 10 + digit;
  }
  *value = parsed;
  return true;
}

static bool parse_crc_footer(const char *line, uint32_t *crc) {
  size_t length = strcspn(line, "\r\n");
  if (length != 17 || strncmp(line, "# CRC32: ", 9) != 0 ||
      !line_ends_here(line + length))
    return false;
  uint32_t value = 0;
  for (size_t i = 9; i < 17; i++) {
    unsigned char c = (unsigned char)line[i];
    unsigned digit = c >= '0' && c <= '9'   ? c - '0'
                     : c >= 'a' && c <= 'f' ? c - 'a' + 10
                                            : 16;
    if (digit == 16)
      return false;
    value = value * 16 + digit;
  }
  *crc = value;
  return true;
}

st_error_t st_learner_load(st_learner_t *learner, const char *path) {
  FILE *fp = fopen(path, "rb");
  if (!fp)
    return ST_ERR_IO;
  st_error_t error = ST_ERR_FORMAT;
  st_node_t *new_root = node_new("", 0, ST_TYPE_LITERAL);
  /* Only validated records justify index storage. The declared count alone
   * must not amplify a small malformed file into a huge allocation. */
  typedef struct {
    st_node_t *node;
    uint16_t depth;
  } load_entry_t;
  load_entry_t *entries = NULL;
  size_t entry_capacity = 0;
  if (!new_root) {
    fclose(fp);
    return ST_ERR_MEMORY;
  }

  char line[128];
  uint32_t saved_total = 0, node_count = 0;
  st_line_status_t status = st_read_line(fp, line, sizeof(line));
  if (status != ST_LINE_OK || !line_equals(line, "# shelltype-learner v5"))
    goto done;
  status = st_read_line(fp, line, sizeof(line));
  if (status != ST_LINE_OK || strncmp(line, "# total-commands: ", 18) != 0)
    goto done;
  char *end = NULL;
  if (!parse_u32_field(line + 18, &end, &saved_total) || !line_ends_here(end))
    goto done;
  status = st_read_line(fp, line, sizeof(line));
  if (status != ST_LINE_OK || strncmp(line, "# nodes: ", 9) != 0 ||
      !parse_u32_field(line + 9, &end, &node_count) || !line_ends_here(end) ||
      node_count == UINT32_MAX)
    goto done;

  uint32_t computed_crc = 0;
  for (uint32_t expected_id = 1; expected_id <= node_count; expected_id++) {
    unsigned char *record = NULL;
    size_t record_length = 0;
    error = read_outer_record(fp, &record, &record_length, &computed_crc);
    if (error != ST_OK)
      goto done;
    shell_netstring_view_t fields[8];
    size_t offset = 0;
    bool valid = true;
    for (size_t field = 0; field < 8; field++)
      valid = valid && take_netstring_field((const char *)record, record_length,
                                            &offset, &fields[field]);
    if (!valid || offset != record_length) {
      free(record);
      error = ST_ERR_FORMAT;
      goto done;
    }
    uint32_t id, parent_id, type_value, count, observations;
    if (!parse_u32_view(fields[0], &id) || id != expected_id ||
        !parse_u32_view(fields[1], &parent_id) || parent_id >= id ||
        fields[2].payload_length != 1 ||
        (fields[2].payload[0] != 'L' && fields[2].payload[0] != 'T') ||
        !parse_u32_view(fields[3], &type_value) ||
        type_value >= ST_TYPE_COUNT || !parse_u32_view(fields[4], &count) ||
        count == 0 || !parse_u32_view(fields[6], &observations)) {
      free(record);
      error = ST_ERR_FORMAT;
      goto done;
    }
    /* IDs are consecutive, so every smaller nonzero ID is already in the
     * index. The root is implicit and needs no allocated entry. */
    st_node_t *parent = parent_id ? entries[parent_id - 1].node : new_root;
    uint16_t parent_depth = parent_id ? entries[parent_id - 1].depth : 0;
    if (parent_depth >= ST_MAX_CMD_TOKENS) {
      free(record);
      error = ST_ERR_FORMAT;
      goto done;
    }
    st_token_type_t type = (st_token_type_t)type_value;
    bool literal = fields[2].payload[0] == 'L';
    if (literal != (type == ST_TYPE_LITERAL) ||
        (literal ? fields[7].payload_length >= ST_MAX_TOKEN_LEN
                 : fields[7].payload_length != 0)) {
      free(record);
      error = ST_ERR_FORMAT;
      goto done;
    }
    const char *token =
        literal ? (const char *)fields[7].payload : st_type_symbol[type];
    size_t token_length = literal ? fields[7].payload_length : strlen(token);
    if (node_find_child(parent, token, token_length, type)) {
      free(record);
      error = ST_ERR_FORMAT;
      goto done;
    }
    bool mixed = field_equals(fields[5], "!");
    const st_metadata_entry_t *common = NULL;
    if (!field_equals(fields[5], "-") && !mixed) {
      char metadata[ST_MAX_TOKEN_LEN];
      if (fields[5].payload_length >= sizeof(metadata)) {
        free(record);
        error = ST_ERR_FORMAT;
        goto done;
      }
      memcpy(metadata, fields[5].payload, fields[5].payload_length);
      metadata[fields[5].payload_length] = '\0';
      common = st_metadata_lookup(type, metadata);
    }
    if ((!field_equals(fields[5], "-") && !mixed &&
         (!common || !field_equals(fields[5], common->name))) ||
        (literal && (observations != 0 || mixed || common)) ||
        (!literal && (observations != count || (mixed == (common != NULL)))) ||
        (common && (common->type != type || type == ST_TYPE_SEMVER))) {
      free(record);
      error = ST_ERR_FORMAT;
      goto done;
    }
    if (expected_id > entry_capacity) {
      size_t capacity = entry_capacity == 0               ? 16
                        : entry_capacity > node_count / 2 ? node_count
                                                          : entry_capacity * 2;
      if (capacity > node_count)
        capacity = node_count;
      if (capacity > SIZE_MAX / sizeof(*entries)) {
        free(record);
        error = ST_ERR_LIMIT;
        goto done;
      }
      load_entry_t *grown = realloc(entries, capacity * sizeof(*entries));
      if (!grown) {
        free(record);
        error = ST_ERR_MEMORY;
        goto done;
      }
      entries = grown;
      entry_capacity = capacity;
    }
    st_node_t *child = node_new(token, token_length, type);
    if (!child) {
      free(record);
      error = ST_ERR_MEMORY;
      goto done;
    }
    child->count = count;
    child->observed_types = literal ? 0 : (UINT64_C(1) << type);
    child->metadata_observations = observations;
    child->common_metadata = common ? (uint16_t)common->id : ST_META_NONE;
    child->metadata_mixed = mixed;
    if (!node_ensure_capacity(parent, parent->num_children + 1)) {
      node_free(child);
      free(record);
      error = ST_ERR_MEMORY;
      goto done;
    }
    parent->children[parent->num_children++] = child;
    entries[id - 1] = (load_entry_t){child, (uint16_t)(parent_depth + 1)};
    free(record);
  }

  /* From here onward every validation failure is a format error. The record
   * reader leaves error as ST_OK after the final successful node. */
  error = ST_ERR_FORMAT;
  status = st_read_line(fp, line, sizeof(line));
  uint32_t expected_crc = 0;
  if (status != ST_LINE_OK || !parse_crc_footer(line, &expected_crc) ||
      expected_crc != computed_crc)
    goto done;
  status = st_read_line(fp, line, sizeof(line));
  if (status != ST_LINE_EOF)
    goto done;
  new_root->count = saved_total;
  if (!node_counts_valid(new_root))
    goto done;
  uint64_t reconstructed_total = 0;
  for (size_t i = 0; i < new_root->num_children; i++)
    reconstructed_total += new_root->children[i]->count;
  if (reconstructed_total != saved_total)
    goto done;
  if (fclose(fp) != 0) {
    fp = NULL;
    error = ST_ERR_IO;
    goto done;
  }
  fp = NULL;
  free(entries);
  st_node_t *old_root = learner->trie.root;
  learner->trie.root = new_root;
  learner->trie.total_commands = saved_total;
  node_free(old_root);
  return ST_OK;

done:
  if (status == ST_LINE_IO)
    error = ST_ERR_IO;
  free(entries);
  node_free(new_root);
  if (fp && fclose(fp) != 0 && error == ST_ERR_FORMAT)
    error = ST_ERR_IO;
  return error;
}
