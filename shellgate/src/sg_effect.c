#include "sg_alloc.h"
#include "sg_effect_internal.h"
#include "shell_netstring.h"
#include "shell_processor.h"

#include <stdlib.h>
#include <string.h>

typedef struct {
  sg_effect_rule_t rule;
  int rank;
} sg_effect_step_t;

struct sg_effect_plan {
  size_t count;
  bool launch_fds;
  sg_effect_step_t steps[];
};

static bool operand_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_REQUEST_BODY_FILE ||
         kind == SG_EFFECT_PERMISSION_TARGET;
}

static bool cwd_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_CWD_IS || kind == SG_EFFECT_CWD_IS_NOT;
}

static bool launch_file_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_AUX_FD_HAS_FILE ||
         kind == SG_EFFECT_AUX_FD_LACKS_FILE;
}

bool sg_effect_needs_launch_fds(const sg_effect_plan_t *plan) {
  return plan && plan->launch_fds;
}

static bool total_property(sg_effect_kind_t kind) {
  return cwd_kind(kind) || launch_file_kind(kind) ||
         kind == SG_EFFECT_ASYNC_COMMAND;
}

static bool node_kind(sg_effect_kind_t kind) {
  return operand_kind(kind) || total_property(kind) ||
         kind == SG_EFFECT_COMMAND;
}

static bool file_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_FILE_READ || kind == SG_EFFECT_FILE_OUTPUT ||
         kind == SG_EFFECT_FILE_OUTPUT_NONAPPEND || operand_kind(kind);
}

/* Paths in the plan are lexical keys, not shell words or filesystem paths
 * to resolve at compile time. Keep parent components exactly as Shellsplit
 * does. */
static bool valid_path(const char *p, size_t n) {
  if (!n || n > SG_EFFECT_MAX_PATH || p[0] != '/' || memchr(p, 0, n))
    return false;
  if (n == 1)
    return true;
  for (size_t start = 1, i = 1; i <= n; ++i) {
    if (i != n && p[i] != '/')
      continue;
    if (i == start || (i == start + 1 && p[start] == '.'))
      return false;
    start = i + 1;
  }
  return true;
}

static bool valid_operand_bytes(sg_effect_operand_bytes_t span) {
  return span.length ? span.data && span.length <= SG_EFFECT_MAX_OPERAND_TEXT &&
                           !memchr(span.data, 0, span.length)
                     : !span.data;
}

static bool valid_operand_model(const sg_effect_operand_model_t *m) {
  return m && m->shape_policy && m->command.length &&
         (m->from_end || m->argument) && m->argument < SHELL_DEP_MAX_TOKENS &&
         valid_operand_bytes(m->command) &&
         valid_operand_bytes(m->file_prefix) &&
         valid_operand_bytes(m->no_file) &&
         valid_operand_bytes(m->unresolved_prefix);
}

static bool valid_clause(const sg_effect_clause_t *c) {
  if (operand_kind(c->kind) ? !valid_operand_model(c->operand_model)
                            : c->operand_model != NULL)
    return false;
  if (c->kind == SG_EFFECT_PIPE)
    return !c->path && !c->path_length;
  if (c->peer_policy)
    return false;
  if (cwd_kind(c->kind) || launch_file_kind(c->kind))
    return c->path && valid_path(c->path, c->path_length);
  if (c->kind == SG_EFFECT_COMMAND || c->kind == SG_EFFECT_ASYNC_COMMAND)
    return !c->path && !c->path_length;
  return file_kind(c->kind) &&
         (c->path ? valid_path(c->path, c->path_length) : !c->path_length);
}

static bool valid_rule(const sg_effect_rule_t *r) {
  switch (r->outcome) {
  case SG_VERDICT_REVIEW:
  case SG_VERDICT_NEEDS_REASON:
  case SG_VERDICT_DENY:
  case SG_VERDICT_DENY_ESCALATE:
    break;
  default:
    return false;
  }
  if (!valid_clause(&r->first))
    return false;
  switch (r->action) {
  case SG_EFFECT_RESTRICT_ON_MATCH:
  case SG_EFFECT_DENY_IF:
    break;
  case SG_EFFECT_REQUIRE:
    if (!total_property(r->first.kind) || r->second.kind != SG_EFFECT_NONE)
      return false;
    break;
  case SG_EFFECT_REQUIRE_PRIOR_SUCCESS:
    return r->first.kind == SG_EFFECT_COMMAND && r->first.owner_policy &&
           r->second.kind == SG_EFFECT_COMMAND && r->second.owner_policy &&
           !r->join && valid_clause(&r->second);
  default:
    return false;
  }
  if (r->second.kind == SG_EFFECT_NONE)
    return !r->join && !r->second.path && !r->second.path_length &&
           !r->second.owner_policy && !r->second.peer_policy &&
           !r->second.operand_model;
  if (!valid_clause(&r->second) || !r->join)
    return false;
  if (r->join == SG_EFFECT_JOIN_SCOPE)
    return true;
  if (r->join & ~(SG_EFFECT_JOIN_OWNER | SG_EFFECT_JOIN_FILE |
                  SG_EFFECT_JOIN_PEER_TO_OWNER))
    return false;
  if ((r->join & SG_EFFECT_JOIN_FILE) &&
      (!file_kind(r->first.kind) || !file_kind(r->second.kind)))
    return false;
  return !(r->join & SG_EFFECT_JOIN_PEER_TO_OWNER) ||
         r->first.kind == SG_EFFECT_PIPE;
}

static int id_cmp(const void *pa, const void *pb) {
  const sg_effect_step_t *a = pa, *b = pb;
  return (a->rule.id > b->rule.id) - (a->rule.id < b->rule.id);
}

static int step_cmp(const void *pa, const void *pb) {
  const sg_effect_step_t *a = pa, *b = pb;
  return a->rank == b->rank ? id_cmp(pa, pb) : b->rank - a->rank;
}

/* Keep the model pool after the sortable steps. Sorting moves references,
 * not the compiled model objects they reference. */
_Static_assert(_Alignof(sg_effect_step_t) >=
                   _Alignof(sg_effect_operand_model_t),
               "model pool alignment");
_Static_assert(offsetof(sg_effect_plan_t, steps) == sizeof(sg_effect_plan_t),
               "plan header has no padding after its flexible array offset");

static size_t operand_text_bytes(const sg_effect_operand_model_t *m) {
  return m->command.length + m->file_prefix.length + m->no_file.length +
         m->unresolved_prefix.length;
}

static void copy_operand_bytes(sg_effect_operand_bytes_t *span, char **dst) {
  if (span->length) {
    memcpy(*dst, span->data, span->length);
    span->data = *dst;
    *dst += span->length;
  }
}

sg_error_t sg_effect_compile(const sg_effect_rule_t *rules, size_t count,
                             sg_effect_plan_t **out) {
  *out = NULL;
  if (!count)
    return SG_OK;
  if (!rules || count > SG_EFFECT_MAX_RULES ||
      count > (SIZE_MAX - sizeof(sg_effect_plan_t)) / sizeof(sg_effect_step_t))
    return SG_ERR_INVALID;
  size_t bytes = sizeof(sg_effect_plan_t) + count * sizeof(sg_effect_step_t);
  size_t models = 0;
  for (size_t i = 0; i < count; ++i) {
    if (!valid_rule(&rules[i]))
      return SG_ERR_INVALID;
    size_t n = rules[i].first.path_length + rules[i].second.path_length;
    const sg_effect_operand_model_t *decl[] = {rules[i].first.operand_model,
                                               rules[i].second.operand_model};
    for (size_t j = 0; j < 2; ++j) {
      if (decl[j]) {
        ++models;
        n += sizeof(*decl[j]) + operand_text_bytes(decl[j]);
      }
    }
    if (n > SIZE_MAX - bytes)
      return SG_ERR_INVALID;
    bytes += n;
  }
  sg_effect_plan_t *plan = malloc(bytes);
  if (!plan)
    return SG_ERR_MEMORY;
  plan->count = count;
  plan->launch_fds = false;
  sg_effect_operand_model_t *model =
      (sg_effect_operand_model_t *)(plan->steps + count);
  char *paths = (char *)(model + models);
  for (size_t i = 0; i < count; ++i) {
    sg_effect_step_t *step = &plan->steps[i];
    step->rule = rules[i];
    plan->launch_fds |= launch_file_kind(step->rule.first.kind) ||
                        launch_file_kind(step->rule.second.kind);
    step->rank = sg_verdict_rank(step->rule.outcome);
    sg_effect_clause_t *clauses[] = {&step->rule.first, &step->rule.second};
    for (size_t k = 0; k < 2; ++k) {
      sg_effect_clause_t *c = clauses[k];
      if (c->operand_model) {
        *model = *c->operand_model;
        copy_operand_bytes(&model->command, &paths);
        copy_operand_bytes(&model->file_prefix, &paths);
        copy_operand_bytes(&model->no_file, &paths);
        copy_operand_bytes(&model->unresolved_prefix, &paths);
        c->operand_model = model++;
      }
      if (c->path) {
        memcpy(paths, c->path, c->path_length);
        c->path = paths;
        paths += c->path_length;
      }
    }
  }
  qsort(plan->steps, count, sizeof(plan->steps[0]), id_cmp);
  for (size_t i = 1; i < count; ++i) {
    if (plan->steps[i - 1].rule.id == plan->steps[i].rule.id) {
      free(plan);
      return SG_ERR_INVALID;
    }
  }
  qsort(plan->steps, count, sizeof(plan->steps[0]), step_cmp);
  *out = plan;
  return SG_OK;
}

typedef enum { FACT_NO, FACT_UNKNOWN, FACT_YES } fact_truth_t;

typedef struct {
  uint32_t owner, peer;
  const shell_dep_doc_t *file;
  fact_truth_t certainty;
} effect_fact_t;

typedef struct {
  char data[SG_EFFECT_MAX_PATH + 1]; /* accommodates curl's leading @ */
  shell_dep_doc_t file;
} operand_storage_t;

/* A direct graph projection, including reached setup-only output opens. An
 * ARG edge is not a read or a write. Descriptor duplication is not an open.
 * Expansion failure publishes no open; an unresolved name is a candidate. */
static bool project(const shell_dep_graph_t *g, uint32_t i,
                    sg_effect_kind_t kind, effect_fact_t *out) {
  const shell_dep_edge_t *e = &g->edges[i];
  if (kind == SG_EFFECT_PIPE) {
    if (e->type != SHELL_EDGE_PIPE)
      return false;
    *out =
        (effect_fact_t){.owner = e->from, .peer = e->to, .certainty = FACT_YES};
    return true;
  }
  bool read = kind == SG_EFFECT_FILE_READ;
  if (read ? e->type != SHELL_EDGE_READ
           : (e->type != SHELL_EDGE_WRITE && e->type != SHELL_EDGE_APPEND &&
              e->type != SHELL_EDGE_FD_OPEN))
    return false;
  if (e->type == SHELL_EDGE_FD_OPEN &&
      (e->flags & SHELL_DEP_EDGE_FLAG_FD_OPEN_DUP))
    return false;
  if (kind == SG_EFFECT_FILE_OUTPUT_NONAPPEND &&
      (e->type == SHELL_EDGE_APPEND ||
       (e->type == SHELL_EDGE_FD_OPEN &&
        (e->flags & SHELL_DEP_EDGE_FLAG_FD_OPEN_APPEND))))
    return false;
  const shell_dep_node_t *node = &g->nodes[read ? e->from : e->to];
  if (node->type != SHELL_NODE_DOC || node->doc.kind != SHELL_DOC_FILE ||
      (node->doc.flags & SHELL_DEP_DOC_FLAG_EXPANSION_FAILED))
    return false;
  *out = (effect_fact_t){.owner = read ? e->to : e->from,
                         .file = &node->doc,
                         .certainty = FACT_YES};
  return true;
}

static fact_truth_t path_test(const shell_dep_graph_t *g,
                              const shell_dep_doc_t *doc,
                              const sg_effect_clause_t *c) {
  if (!c->path)
    return FACT_YES;
  if (!doc)
    return FACT_UNKNOWN;
  char path[SG_EFFECT_MAX_PATH + 1];
  shell_dep_file_identity_t identity;
  if (!shell_dep_doc_file_identity_write(g, doc, path, sizeof(path),
                                         &identity) ||
      !identity.absolute)
    return FACT_UNKNOWN;
  return identity.length == c->path_length &&
                 memcmp(path, c->path, identity.length) == 0
             ? FACT_YES
             : FACT_NO;
}

static fact_truth_t join_test(const shell_dep_graph_t *g, uint32_t join,
                              const effect_fact_t *a, const effect_fact_t *b) {
  if (((join & SG_EFFECT_JOIN_OWNER) && a->owner != b->owner) ||
      ((join & SG_EFFECT_JOIN_PEER_TO_OWNER) && a->peer != b->owner))
    return FACT_NO;
  if (!(join & SG_EFFECT_JOIN_FILE))
    return FACT_YES;
  if (!a->file || !b->file)
    return FACT_UNKNOWN;
  char pa[SG_EFFECT_MAX_PATH + 1], pb[SG_EFFECT_MAX_PATH + 1];
  shell_dep_file_identity_t ia, ib;
  if (!shell_dep_doc_file_identity_write(g, a->file, pa, sizeof(pa), &ia) ||
      !shell_dep_doc_file_identity_write(g, b->file, pb, sizeof(pb), &ib))
    return FACT_UNKNOWN;
  if (!ia.absolute || !ib.absolute)
    return FACT_UNKNOWN;
  return ia.length == ib.length && memcmp(pa, pb, ia.length) == 0 ? FACT_YES
                                                                  : FACT_NO;
}

/* Use Shellsplit's static-word contract only. Do not use the literal
 * spelling as a substitute for dynamic argv, nor expand assignment-context
 * tilde locally. The two graph entry paths have the same contract. */
typedef struct {
  char *data;
  size_t length, capacity;
  bool incomplete;
} effect_word_t;

static bool write_word_byte(unsigned char byte, size_t offset, void *context) {
  (void)offset;
  effect_word_t *word = context;
  if (word->length == word->capacity || byte == 0) {
    word->incomplete = true;
    return false;
  }
  word->data[word->length++] = (char)byte;
  return true;
}

/* Return only established single argv words, not dynamic expressions or
 * erased source words. Apply the same context guard as command policies. */
static bool decode_arg(const shell_dep_cmd_t *cmd, uint32_t i, char *out,
                       size_t cap, size_t *len) {
  const char *token = cmd->tokens[i];
  size_t n = cmd->token_lens[i];
  if (n > 8192 || (memchr(token, '=', n) && memchr(token, '~', n)))
    return false;
  effect_word_t word = {.data = out, .capacity = cap};
  if (!shell_visit_static_word(token, n, write_word_byte, &word, len) ||
      word.incomplete || *len != word.length)
    return false;
  return *len ||
         (n == 2 && (!memcmp(token, "''", 2) || !memcmp(token, "\"\"", 2)));
}

static fact_truth_t command_test(const shell_dep_node_t *node,
                                 const st_policy_t *policy, sg_error_t *error) {
  if (!policy)
    return FACT_YES;
  if (node->type != SHELL_NODE_CMD || node->cmd.kind != SHELL_COMMAND_SIMPLE ||
      !node->cmd.token_count)
    return FACT_UNKNOWN;
  const shell_dep_cmd_t *cmd = &node->cmd;
  unsigned char argv[8192];
  size_t used = 0;
  char word[8192];
  for (uint32_t i = 0; i < cmd->token_count; ++i) {
    size_t decoded, encoded;
    if (!decode_arg(cmd, i, word, sizeof(word), &decoded) ||
        shell_netstring_write(argv + used, sizeof(argv) - used,
                              (const unsigned char *)word, decoded,
                              &encoded) != SHELL_NETSTRING_OK)
      return FACT_UNKNOWN;
    used += encoded;
  }
  bool matches = false;
  st_error_t status = st_policy_match_view(
      policy, (st_netargv_view_t){.data = (const char *)argv, .length = used},
      &matches);
  if (status != ST_OK) {
    *error = status == ST_ERR_MEMORY  ? SG_ERR_MEMORY
             : status == ST_ERR_LIMIT ? SG_ERR_TRUNC
                                      : SG_ERR_PARSE;
    return FACT_UNKNOWN;
  }
  return matches ? FACT_YES : FACT_NO;
}

static bool same_operand_word(const char *p, size_t n,
                              sg_effect_operand_bytes_t word) {
  return word.length && word.length == n && !memcmp(p, word.data, n);
}

static bool operand_prefix(const char *p, size_t n,
                           sg_effect_operand_bytes_t prefix) {
  return prefix.length && prefix.length <= n &&
         !memcmp(p, prefix.data, prefix.length);
}

/* Scope limits uncertainty to the policy's command. Only the borrowed
 * command policy knows the admitted invocation shape. No options, tool
 * names, or operand conventions are encoded here. */
static bool project_operand(const shell_dep_graph_t *g, uint32_t i,
                            const sg_effect_operand_model_t *model,
                            effect_fact_t *out, operand_storage_t *storage,
                            sg_error_t *error) {
  const shell_dep_node_t *node = &g->nodes[i];
  if (node->type != SHELL_NODE_CMD || node->cmd.kind != SHELL_COMMAND_SIMPLE ||
      !node->cmd.token_count)
    return false;
  const shell_dep_cmd_t *cmd = &node->cmd;
  uint32_t head =
      cmd->effective_command_known ? cmd->effective_command_token : 0;
  size_t len;
  *out = (effect_fact_t){.owner = i, .certainty = FACT_UNKNOWN};
  if (!decode_arg(cmd, head, storage->data, sizeof(storage->data), &len))
    return true;
  if (!cmd->effective_command_known)
    return true;
  if (!same_operand_word(storage->data, len, model->command))
    return false;
  if (head || cmd->effective_command_wrapper != SHELL_DEP_COMMAND_DIRECT ||
      command_test(node, model->shape_policy, error) != FACT_YES)
    return true;
  if (model->argument >= cmd->token_count)
    return true;
  uint32_t index = model->from_end ? cmd->token_count - 1 - model->argument
                                   : model->argument;
  if (!index ||
      !decode_arg(cmd, index, storage->data, sizeof(storage->data), &len))
    return true;
  const char *word = storage->data;
  if (same_operand_word(word, len, model->no_file))
    return false;
  if (operand_prefix(word, len, model->unresolved_prefix))
    return true;
  size_t skip = model->file_prefix.length;
  if (skip && !operand_prefix(word, len, model->file_prefix))
    return false;
  if (len == skip)
    return true;

  const char *value = word + skip;
  uint32_t length = (uint32_t)(len - skip);
  /* A transient resolved FILE document, never inserted into the graph. */
  storage->file = (shell_dep_doc_t){.kind = SHELL_DOC_FILE,
                                    .path = value,
                                    .path_len = length,
                                    .cwd_offset = cmd->cwd_offset,
                                    .cwd_known = cmd->cwd_known,
                                    .cwd_absolute = cmd->cwd_absolute,
                                    .value = value,
                                    .value_len = length,
                                    .flags = SHELL_DEP_DOC_FLAG_RESOLVED_PATH};
  out->file = &storage->file;
  out->certainty = FACT_YES;
  return true;
}

static bool project_clause(const shell_dep_graph_t *g, uint32_t i,
                           const sg_effect_clause_t *clause, effect_fact_t *out,
                           operand_storage_t *storage, sg_error_t *error) {
  if (clause->operand_model)
    return project_operand(g, i, clause->operand_model, out, storage, error);
  if (!node_kind(clause->kind))
    return project(g, i, clause->kind, out);
  const shell_dep_node_t *node = &g->nodes[i];
  if (node->type != SHELL_NODE_CMD ||
      (clause->kind != SG_EFFECT_ASYNC_COMMAND &&
       (node->cmd.kind != SHELL_COMMAND_SIMPLE || !node->cmd.token_count)))
    return false;
  *out = (effect_fact_t){.owner = i, .certainty = FACT_YES};
  return true;
}

static fact_truth_t launch_file_test(const shell_dep_graph_t *g,
                                     const shell_dep_cmd_t *cmd,
                                     const sg_effect_clause_t *c) {
  bool unknown = false;
  bool lacks = c->kind == SG_EFFECT_AUX_FD_LACKS_FILE;
  for (uint32_t slot = 0; slot < SHELL_DEP_LAUNCH_FD_COUNT; ++slot) {
    uint16_t file = cmd->launch_files[slot];
    if (file == SHELL_DEP_LAUNCH_FILE_NONE)
      continue;
    if (file == SHELL_DEP_LAUNCH_FILE_UNKNOWN) {
      unknown = true;
      continue;
    }
    fact_truth_t matches = path_test(g, &g->nodes[file - 1].doc, c);
    if (matches == FACT_YES)
      return lacks ? FACT_NO : FACT_YES;
    unknown |= matches == FACT_UNKNOWN;
  }
  return unknown ? FACT_UNKNOWN : lacks ? FACT_YES : FACT_NO;
}

static fact_truth_t property_test(const shell_dep_graph_t *g,
                                  const sg_effect_clause_t *c, uint32_t owner) {
  const shell_dep_cmd_t *cmd = &g->nodes[owner].cmd;
  if (c->kind == SG_EFFECT_ASYNC_COMMAND)
    return cmd->backgrounded ? FACT_YES : FACT_NO;
  if (launch_file_kind(c->kind))
    return launch_file_test(g, cmd, c);
  if (!cmd->cwd_known || !cmd->cwd_absolute)
    return FACT_UNKNOWN;
  const char *path = g->cwd_buf.data + cmd->cwd_offset;
  bool same =
      strlen(path) == c->path_length && !memcmp(path, c->path, c->path_length);
  return (same != (c->kind == SG_EFFECT_CWD_IS_NOT)) ? FACT_YES : FACT_NO;
}

/* Violation of subject -> predicate. An unknown subject can't produce a
 * proven violation, and cannot matter when the predicate already holds. */
static fact_truth_t requirement_test(const shell_dep_graph_t *g,
                                     const sg_effect_clause_t *c,
                                     uint32_t owner, sg_error_t *error) {
  fact_truth_t predicate = property_test(g, c, owner);
  if (predicate == FACT_YES)
    return FACT_NO;
  fact_truth_t subject = command_test(&g->nodes[owner], c->owner_policy, error);
  if (subject == FACT_NO)
    return FACT_NO;
  return subject == FACT_YES && predicate == FACT_NO ? FACT_YES : FACT_UNKNOWN;
}

/* False dominates an unknown in a conjunction. */
static fact_truth_t clause_test(const shell_dep_graph_t *g,
                                const sg_effect_clause_t *c,
                                const effect_fact_t *fact, sg_error_t *error) {
  fact_truth_t result = total_property(c->kind)
                            ? property_test(g, c, fact->owner)
                            : path_test(g, fact->file, c);
  if (fact->certainty < result)
    result = fact->certainty;
  if (result != FACT_NO && c->owner_policy) {
    fact_truth_t cond =
        command_test(&g->nodes[fact->owner], c->owner_policy, error);
    if (cond < result)
      result = cond;
  }
  if (result != FACT_NO && *error == SG_OK && c->peer_policy) {
    fact_truth_t cond =
        command_test(&g->nodes[fact->peer], c->peer_policy, error);
    if (cond < result)
      result = cond;
  }
  return result;
}

/* Enumeration is the initial plan strategy. Count visits independently of
 * Shellsplit's source-size budget so borrowed and source evaluation have
 * the same policy-plan limit. Check the limit before visiting any graph edge or
 * node candidate. */
#define SG_EFFECT_MAX_VISITS (UINT32_C(1) << 22)

static void consider(sg_effect_result_t *best, int *rank,
                     const sg_effect_step_t *step, fact_truth_t truth,
                     uint32_t first, uint32_t second, uint32_t first_owner,
                     uint32_t second_owner) {
  if (truth == FACT_NO ||
      (truth == FACT_UNKNOWN && step->rule.action == SG_EFFECT_DENY_IF))
    return;
  sg_verdict_t verdict =
      truth == FACT_UNKNOWN && step->rule.action == SG_EFFECT_RESTRICT_ON_MATCH
          ? SG_VERDICT_REVIEW
          : step->rule.outcome;
  int next = sg_verdict_rank(verdict);
  if (next < *rank || (next == *rank && !(truth == FACT_YES &&
                                          best->status == SG_EFFECT_UNKNOWN)))
    return;
  *rank = next;
  *best = (sg_effect_result_t){.status = truth == FACT_YES ? SG_EFFECT_MATCH
                                                           : SG_EFFECT_UNKNOWN,
                               .verdict = verdict,
                               .rule_id = step->rule.id,
                               .first_edge = first,
                               .second_edge = second,
                               .first_owner = first_owner,
                               .second_owner = second_owner};
}

typedef struct {
  uint32_t index, owner;
  fact_truth_t truth;
} scope_witness_t;

/* A scope join has no pairwise predicate except distinct occurrence. The
 * strongest two first-side witnesses suffice: only one can conflict with
 * any given second-side candidate. At most one pass over each domain. */
static sg_error_t eval_scope(const sg_effect_step_t *step,
                             const shell_dep_graph_t *graph, uint32_t *visits,
                             sg_effect_result_t *best, int *rank,
                             bool *decided) {
  const sg_effect_clause_t *a = &step->rule.first, *b = &step->rule.second;
  bool a_node = node_kind(a->kind), b_node = node_kind(b->kind);
  uint32_t a_count = a_node ? graph->node_count : graph->edge_count;
  uint32_t b_count = b_node ? graph->node_count : graph->edge_count;
  scope_witness_t top = {0}, runner_up = {0};
  operand_storage_t storage;
  sg_error_t error = SG_OK;
  for (uint32_t i = 0; i < a_count; ++i) {
    if (++*visits > SG_EFFECT_MAX_VISITS)
      return SG_ERR_TRUNC;
    effect_fact_t fact;
    bool projected = project_clause(graph, i, a, &fact, &storage, &error);
    if (error != SG_OK)
      return error;
    if (!projected)
      continue;
    fact_truth_t truth = clause_test(graph, a, &fact, &error);
    if (error != SG_OK)
      return error;
    if (truth == FACT_UNKNOWN && step->rule.action == SG_EFFECT_DENY_IF)
      continue;
    scope_witness_t candidate = {i, fact.owner, truth};
    if (truth > top.truth) {
      runner_up = top;
      top = candidate;
    } else if (truth > runner_up.truth) {
      runner_up = candidate;
    }
    if (top.truth == FACT_YES &&
        (a_node != b_node || runner_up.truth == FACT_YES))
      break;
  }
  if (top.truth == FACT_NO)
    return SG_OK;
  for (uint32_t i = 0; i < b_count; ++i) {
    if (++*visits > SG_EFFECT_MAX_VISITS)
      return SG_ERR_TRUNC;
    scope_witness_t left =
        (a_node == b_node && top.index == i) ? runner_up : top;
    if (left.truth == FACT_NO)
      continue;
    effect_fact_t fact;
    bool projected = project_clause(graph, i, b, &fact, &storage, &error);
    if (error != SG_OK)
      return error;
    if (!projected)
      continue;
    fact_truth_t truth = clause_test(graph, b, &fact, &error);
    if (error != SG_OK)
      return error;
    if (left.truth < truth)
      truth = left.truth;
    consider(best, rank, step, truth, a_node ? UINT32_MAX : left.index,
             b_node ? UINT32_MAX : i, left.owner, fact.owner);
    if (truth == FACT_YES) {
      *decided = true;
      return SG_OK;
    }
  }
  return SG_OK;
}

/* IDs are biased by one so zero means no stage. A group is one root-list
 * stage; its two status arms are not successive commands in that list. */
_Static_assert(SHELL_DEP_MAX_NODES < UINT8_MAX, "success model node IDs");
typedef struct {
  uint8_t head;
  uint8_t next[SHELL_DEP_MAX_NODES];
  uint8_t connector[SHELL_DEP_MAX_NODES];
  uint8_t condition[SHELL_DEP_MAX_NODES];
  uint8_t yes[SHELL_DEP_MAX_NODES], no[SHELL_DEP_MAX_NODES];
} success_model_t;

static bool success_direct(const shell_dep_node_t *node) {
  return node->type == SHELL_NODE_CMD &&
         node->cmd.kind == SHELL_COMMAND_SIMPLE && node->cmd.token_count &&
         node->cmd.effective_command_known &&
         node->cmd.effective_command_wrapper == SHELL_DEP_COMMAND_DIRECT &&
         !node->cmd.backgrounded &&
         node->cmd.pipeline_time_mode == SHELL_PIPE_TIME_NONE &&
         !node->cmd.has_redirections && !node->execution_ordinal;
}

static bool success_inherited_io(const shell_dep_edge_t *edge,
                                 const shell_dep_node_t *from,
                                 const shell_dep_node_t *to) {
  return (edge->type == SHELL_EDGE_READ && from->type == SHELL_NODE_FD &&
          (to->type == SHELL_NODE_CMD || to->type == SHELL_NODE_GROUP) &&
          from->fd.number == 0 && edge->target_fd == 0) ||
         (edge->type == SHELL_EDGE_WRITE && to->type == SHELL_NODE_FD &&
          (from->type == SHELL_NODE_CMD || from->type == SHELL_NODE_GROUP) &&
          to->fd.number > 0 && edge->source_fd == to->fd.number);
}

static bool success_model_build(const shell_dep_graph_t *g,
                                success_model_t *model) {
  if (g->sair_source || g->status != SHELL_DEP_STATUS_OK)
    return false;
  for (uint32_t i = 0; i < g->node_count; ++i) {
    const shell_dep_node_t *node = &g->nodes[i];
    if ((node->type == SHELL_NODE_DOC && node->doc.kind == SHELL_DOC_FILE) ||
        (node->type == SHELL_NODE_FD && node->fd.number <= 2u) ||
        (node->type == SHELL_NODE_GROUP && node->group.if_status_lists &&
         !node->execution_ordinal) ||
        success_direct(node))
      continue;
    return false;
  }

  uint8_t parent[SHELL_DEP_MAX_NODES] = {0};
  for (uint32_t i = 0; i < g->edge_count; ++i) {
    const shell_dep_edge_t *e = &g->edges[i];
    if (e->type != SHELL_EDGE_GROUP)
      continue;
    if (g->nodes[e->from].type != SHELL_NODE_GROUP ||
        g->nodes[e->to].type != SHELL_NODE_CMD || parent[e->to])
      return false;
    parent[e->to] = (uint8_t)(e->from + 1);
  }

  /* Boundary tags identify where ordinary short-circuit lists end and
   * the conditional selects another list. All IDs here are one-based. */
  uint8_t prior[SHELL_DEP_MAX_NODES] = {0};
  uint8_t bridge_from[SHELL_DEP_MAX_NODES] = {0};
  uint8_t bridge_kind[SHELL_DEP_MAX_NODES] = {0};
  uint8_t bridge_seen[SHELL_DEP_MAX_NODES] = {0};
  uint8_t last[SHELL_DEP_MAX_NODES] = {0};
  uint8_t current_condition[SHELL_DEP_MAX_NODES] = {0};
  uint8_t condition_tail[SHELL_DEP_MAX_NODES] = {0};
  uint8_t current_section[SHELL_DEP_MAX_NODES] = {0};
  for (uint32_t i = 0; i < g->node_count; ++i) {
    const shell_dep_node_t *node = &g->nodes[i];
    if (node->type != SHELL_NODE_CMD)
      continue;
    uint8_t entry = node->cmd.if_status_entry;
    if (node->cmd.group_depth != (parent[i] != 0))
      return false;
    if (!parent[i]) {
      if (entry)
        return false;
      continue;
    }
    uint32_t group = parent[i] - 1u;
    uint8_t id = (uint8_t)(i + 1);
    uint8_t current = current_section[group];
    uint8_t condition = current_condition[group];
    switch (entry) {
    case SHELL_DEP_IF_LIST_NONE:
      if (!current)
        return false;
      prior[i] = last[group];
      break;
    case SHELL_DEP_IF_LIST_CONDITION:
      if (!condition)
        model->condition[group] = id;
      else {
        if (current != SHELL_DEP_IF_LIST_THEN)
          return false;
        model->no[condition - 1u] = id;
        bridge_from[i] = condition_tail[group];
        bridge_kind[i] = SHELL_EDGE_OR;
      }
      current_condition[group] = id;
      break;
    case SHELL_DEP_IF_LIST_THEN:
      if (current != SHELL_DEP_IF_LIST_CONDITION)
        return false;
      model->yes[condition - 1u] = id;
      condition_tail[group] = last[group];
      bridge_from[i] = last[group];
      bridge_kind[i] = SHELL_EDGE_AND;
      break;
    case SHELL_DEP_IF_LIST_ELSE:
      if (current != SHELL_DEP_IF_LIST_THEN)
        return false;
      model->no[condition - 1u] = id;
      bridge_from[i] = condition_tail[group];
      bridge_kind[i] = SHELL_EDGE_OR;
      break;
    default:
      return false;
    }
    if (entry)
      current_section[group] = entry;
    last[group] = id;
  }

  for (uint32_t i = 0; i < g->edge_count; ++i) {
    const shell_dep_edge_t *e = &g->edges[i];
    const shell_dep_node_t *from = &g->nodes[e->from];
    const shell_dep_node_t *to = &g->nodes[e->to];
    if (e->type == SHELL_EDGE_ARG || e->type == SHELL_EDGE_GROUP ||
        success_inherited_io(e, from, to))
      continue;
    if ((e->type != SHELL_EDGE_SEQ && e->type != SHELL_EDGE_AND &&
         e->type != SHELL_EDGE_OR) ||
        (from->type != SHELL_NODE_CMD && from->type != SHELL_NODE_GROUP) ||
        (to->type != SHELL_NODE_CMD && to->type != SHELL_NODE_GROUP) ||
        parent[e->from] != parent[e->to])
      return false;
    if (parent[e->from]) {
      if (bridge_kind[e->to]) {
        if (bridge_from[e->to] != e->from + 1u ||
            bridge_kind[e->to] != e->type || bridge_seen[e->to])
          return false;
        bridge_seen[e->to] = true;
        continue;
      }
      if (prior[e->to] != e->from + 1u)
        return false;
    }
    if (model->connector[e->to] || model->next[e->from])
      return false;
    model->connector[e->to] = (uint8_t)e->type;
    model->next[e->from] = (uint8_t)(e->to + 1);
  }

  uint32_t roots = 0;
  for (uint32_t i = 0; i < g->node_count; ++i) {
    const shell_dep_node_t *node = &g->nodes[i];
    if (node->type == SHELL_NODE_GROUP) {
      if (!model->condition[i] ||
          (current_section[i] != SHELL_DEP_IF_LIST_THEN &&
           current_section[i] != SHELL_DEP_IF_LIST_ELSE))
        return false;
    } else if (node->type != SHELL_NODE_CMD)
      continue;
    if (parent[i]) {
      if ((prior[i] && !model->connector[i]) ||
          (bridge_kind[i] && !bridge_seen[i]))
        return false;
      continue;
    }
    ++roots;
    if (!model->connector[i]) {
      if (model->head)
        return false;
      model->head = (uint8_t)(i + 1);
    }
  }
  uint32_t seen = 0;
  for (uint8_t id = model->head; id; id = model->next[id - 1u])
    if (++seen > roots)
      return false;
  return seen == roots;
}

enum { SUCCESS = 1u, FAILURE = 2u, EITHER = SUCCESS | FAILURE };

static sg_error_t success_step(const sg_effect_step_t *step,
                               const shell_dep_graph_t *g, uint32_t i,
                               bool modeled, uint32_t *visits,
                               sg_effect_result_t *best, int *rank,
                               unsigned *status, bool *undecided) {
  if (++*visits > SG_EFFECT_MAX_VISITS)
    return SG_ERR_TRUNC;
  sg_error_t error = SG_OK;
  fact_truth_t target =
      command_test(&g->nodes[i], step->rule.first.owner_policy, &error);
  if (error != SG_OK)
    return error;
  if (target != FACT_NO) {
    consider(best, rank, step, FACT_UNKNOWN, UINT32_MAX, UINT32_MAX, i,
             UINT32_MAX);
    *undecided = true;
    return SG_OK;
  }
  if (modeled) {
    fact_truth_t guard =
        command_test(&g->nodes[i], step->rule.second.owner_policy, &error);
    /* Discard raw command success before applying shell status inversion. */
    *status = guard != FACT_YES                  ? EITHER
              : g->nodes[i].cmd.pipeline_negated ? SUCCESS
                                                 : FAILURE;
  }
  return error;
}

/* Track only paths with no definite successful verifier yet. Every command
 * may return either status, but a successful verifier leaves this path set.
 * Skipped list members keep the previous status. An if transfers each
 * remaining condition outcome to its arm and joins the returned statuses.
 * Certified group members contain no groups, so this recurses one level. */
static SHELL_NONNULL(1, 2, 3, 5, 6, 7, 8, 9) sg_error_t
    success_list(const sg_effect_step_t *step, const shell_dep_graph_t *g,
                 const success_model_t *model, uint8_t head, uint32_t *visits,
                 sg_effect_result_t *best, int *rank, unsigned *returned,
                 bool *undecided) {
  unsigned status = EITHER;
  for (uint8_t id = head; id; id = model->next[id - 1u]) {
    uint32_t i = id - 1u;
    unsigned required = model->connector[i] == SHELL_EDGE_AND  ? SUCCESS
                        : model->connector[i] == SHELL_EDGE_OR ? FAILURE
                                                               : EITHER;
    if (!(status & required))
      continue;
    unsigned skipped = status & ~required;
    if (!model->condition[i]) {
      sg_error_t error = success_step(step, g, i, true, visits, best, rank,
                                      &status, undecided);
      if (error != SG_OK || *undecided)
        return error;
    } else {
      unsigned completed = 0;
      uint8_t head = model->condition[i];
      for (;;) {
        unsigned condition, branch;
        uint32_t at = head - 1u;
        sg_error_t error = success_list(step, g, model, head, visits, best,
                                        rank, &condition, undecided);
        if (error != SG_OK || *undecided)
          return error;
        if (condition & SUCCESS) {
          error = success_list(step, g, model, model->yes[at], visits, best,
                               rank, &branch, undecided);
          if (error != SG_OK || *undecided)
            return error;
          completed |= branch;
        }
        if (!(condition & FAILURE))
          break;
        head = model->no[at];
        if (!head) {
          /* No selected arm: the condition failed, but the if succeeds. */
          completed |= SUCCESS;
          break;
        }
        if (!model->yes[head - 1u]) {
          error = success_list(step, g, model, head, visits, best, rank,
                               &branch, undecided);
          if (error != SG_OK || *undecided)
            return error;
          completed |= branch;
          break;
        }
      }
      /* Invert the compound result, not the status used to select an arm. */
      status = g->nodes[i].group.pipeline_negated
                   ? ((completed & SUCCESS) << 1) | ((completed & FAILURE) >> 1)
                   : completed;
    }
    status |= skipped;
  }
  *returned = status;
  return SG_OK;
}

static sg_error_t eval_prior_success(const sg_effect_step_t *step,
                                     const shell_dep_graph_t *g,
                                     const success_model_t *model,
                                     uint32_t *visits, sg_effect_result_t *best,
                                     int *rank) {
  bool undecided = false;
  unsigned status = EITHER;
  if (model)
    return success_list(step, g, model, model->head, visits, best, rank,
                        &status, &undecided);
  for (uint32_t i = 0; i < g->node_count; ++i) {
    const shell_dep_node_t *node = &g->nodes[i];
    if (node->type != SHELL_NODE_CMD ||
        node->cmd.kind != SHELL_COMMAND_SIMPLE || !node->cmd.token_count)
      continue;
    sg_error_t error = success_step(step, g, i, false, visits, best, rank,
                                    &status, &undecided);
    if (error != SG_OK || undecided)
      return error;
  }
  return SG_OK;
}

sg_error_t sg_effect_eval(const sg_effect_plan_t *plan,
                          const shell_dep_graph_t *graph,
                          sg_effect_result_t *out) {
  sg_effect_result_t best = {.status = SG_EFFECT_NO_MATCH};
  int rank = -1;
  uint32_t visits = 0;
  sg_error_t error = SG_OK;
  success_model_t model;
  bool model_checked = false, modeled = false;
  for (size_t p = 0; p < plan->count; ++p) {
    const sg_effect_step_t *step = &plan->steps[p];
    if (step->rank < rank ||
        (step->rank == rank && best.status == SG_EFFECT_MATCH))
      break;
    if (step->rule.action == SG_EFFECT_REQUIRE_PRIOR_SUCCESS) {
      if (!model_checked) {
        model = (success_model_t){0};
        modeled = success_model_build(graph, &model);
        model_checked = true;
      }
      error = eval_prior_success(step, graph, modeled ? &model : NULL, &visits,
                                 &best, &rank);
      if (error != SG_OK)
        return error;
      continue;
    }
    if (step->rule.join == SG_EFFECT_JOIN_SCOPE) {
      bool decided = false;
      error = eval_scope(step, graph, &visits, &best, &rank, &decided);
      if (error != SG_OK)
        return error;
      if (decided)
        break;
      continue;
    }
    bool first_node = node_kind(step->rule.first.kind);
    bool second_node = node_kind(step->rule.second.kind);
    uint32_t first_count = first_node ? graph->node_count : graph->edge_count;
    uint32_t second_count = second_node ? graph->node_count : graph->edge_count;
    operand_storage_t first_storage, second_storage;
    for (uint32_t i = 0; i < first_count; ++i) {
      if (++visits > SG_EFFECT_MAX_VISITS)
        return SG_ERR_TRUNC;
      effect_fact_t a;
      bool projected = project_clause(graph, i, &step->rule.first, &a,
                                      &first_storage, &error);
      if (error != SG_OK)
        return error;
      if (!projected)
        continue;
      fact_truth_t first =
          step->rule.action == SG_EFFECT_REQUIRE
              ? requirement_test(graph, &step->rule.first, a.owner, &error)
              : clause_test(graph, &step->rule.first, &a, &error);
      if (error != SG_OK)
        return error;
      if (first == FACT_NO ||
          (first == FACT_UNKNOWN && step->rule.action == SG_EFFECT_DENY_IF))
        continue;
      uint32_t first_edge = first_node ? UINT32_MAX : i;
      if (step->rule.second.kind == SG_EFFECT_NONE) {
        consider(&best, &rank, step, first, first_edge, UINT32_MAX, a.owner,
                 UINT32_MAX);
        if (first == FACT_YES)
          goto done; /* No later rule can contribute a stronger outcome. */
        continue;
      }
      for (uint32_t j = 0; j < second_count; ++j) {
        if (++visits > SG_EFFECT_MAX_VISITS)
          return SG_ERR_TRUNC;
        effect_fact_t b;
        if (j == i && first_node == second_node)
          continue;
        projected = project_clause(graph, j, &step->rule.second, &b,
                                   &second_storage, &error);
        if (error != SG_OK)
          return error;
        if (!projected)
          continue;
        fact_truth_t joined = join_test(graph, step->rule.join, &a, &b);
        if (joined == FACT_NO)
          continue;
        fact_truth_t second =
            clause_test(graph, &step->rule.second, &b, &error);
        if (error != SG_OK)
          return error;
        fact_truth_t truth = joined < second ? joined : second;
        if (first < truth)
          truth = first;
        consider(&best, &rank, step, truth, first_edge,
                 second_node ? UINT32_MAX : j, a.owner, b.owner);
        if (truth == FACT_YES)
          goto done;
      }
    }
  }
done:
  *out = best;
  return SG_OK;
}
