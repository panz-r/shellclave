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
  sg_effect_step_t steps[];
};

static bool file_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_FILE_READ || kind == SG_EFFECT_FILE_OUTPUT ||
         kind == SG_EFFECT_FILE_OUTPUT_NONAPPEND;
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

static bool valid_clause(const sg_effect_clause_t *c) {
  if (c->kind == SG_EFFECT_PIPE)
    return !c->path && !c->path_length;
  if (!file_kind(c->kind) || c->peer_policy)
    return false;
  return c->path ? valid_path(c->path, c->path_length) : !c->path_length;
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
  if (r->second.kind == SG_EFFECT_NONE)
    return !r->join && !r->second.path && !r->second.path_length &&
           !r->second.owner_policy && !r->second.peer_policy;
  if (!valid_clause(&r->second) || !r->join ||
      (r->join & ~(SG_EFFECT_JOIN_OWNER | SG_EFFECT_JOIN_FILE |
                   SG_EFFECT_JOIN_PEER_TO_OWNER)))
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

sg_error_t sg_effect_compile(const sg_effect_rule_t *rules, size_t count,
                             sg_effect_plan_t **out) {
  *out = NULL;
  if (!count)
    return SG_OK;
  if (!rules || count > SG_EFFECT_MAX_RULES ||
      count > (SIZE_MAX - sizeof(sg_effect_plan_t)) / sizeof(sg_effect_step_t))
    return SG_ERR_INVALID;
  size_t bytes = sizeof(sg_effect_plan_t) + count * sizeof(sg_effect_step_t);
  for (size_t i = 0; i < count; ++i) {
    if (!valid_rule(&rules[i]))
      return SG_ERR_INVALID;
    size_t n = rules[i].first.path_length + rules[i].second.path_length;
    if (n > SIZE_MAX - bytes)
      return SG_ERR_INVALID;
    bytes += n;
  }
  sg_effect_plan_t *plan = malloc(bytes);
  if (!plan)
    return SG_ERR_MEMORY;
  plan->count = count;
  char *paths = (char *)(plan->steps + count);
  for (size_t i = 0; i < count; ++i) {
    sg_effect_step_t *step = &plan->steps[i];
    step->rule = rules[i];
    step->rank = sg_verdict_rank(step->rule.outcome);
    sg_effect_clause_t *clauses[] = {&step->rule.first, &step->rule.second};
    for (size_t k = 0; k < 2; ++k) {
      sg_effect_clause_t *c = clauses[k];
      if (!c->path)
        continue;
      memcpy(paths, c->path, c->path_length);
      c->path = paths;
      paths += c->path_length;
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
} effect_fact_t;

/* A direct graph projection, including reached setup-only output opens. An
 * ARG edge is not a read or a write. Descriptor duplication is not an open.
 * Expansion failure publishes no open; an unresolved name is a candidate. */
static bool project(const shell_dep_graph_t *g, uint32_t i,
                    sg_effect_kind_t kind, effect_fact_t *out) {
  const shell_dep_edge_t *e = &g->edges[i];
  if (kind == SG_EFFECT_PIPE) {
    if (e->type != SHELL_EDGE_PIPE)
      return false;
    *out = (effect_fact_t){.owner = e->from, .peer = e->to};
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
  *out = (effect_fact_t){.owner = read ? e->to : e->from, .file = &node->doc};
  return true;
}

static fact_truth_t path_test(const shell_dep_graph_t *g,
                              const shell_dep_doc_t *doc,
                              const sg_effect_clause_t *c) {
  if (!c->path)
    return FACT_YES;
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

/* For v1 use Shellsplit's static-word contract only. Do not use the literal
 * spelling as a substitute for dynamic argv, nor expand assignment-context
 * tilde locally. The two graph entry paths have the same contract. */
typedef struct {
  unsigned char data[8192];
  size_t length;
} effect_argv_t;

static bool write_word_byte(unsigned char byte, size_t offset, void *context) {
  (void)offset;
  effect_argv_t *word = context;
  if (word->length == sizeof(word->data))
    return false;
  word->data[word->length++] = byte;
  return true;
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
  effect_argv_t word;
  for (uint32_t i = 0; i < cmd->token_count; ++i) {
    const char *token = cmd->tokens[i];
    size_t n = cmd->token_lens[i];
    if (n > sizeof(word.data) ||
        (memchr(token, '=', n) && memchr(token, '~', n)))
      return FACT_UNKNOWN;
    size_t decoded = 0, encoded = 0;
    word.length = 0;
    if (!shell_visit_static_word(token, n, write_word_byte, &word, &decoded) ||
        decoded != word.length ||
        (!decoded &&
         !(n == 2 && (!memcmp(token, "''", 2) || !memcmp(token, "\"\"", 2)))) ||
        shell_netstring_write(argv + used, sizeof(argv) - used, word.data,
                              decoded, &encoded) != SHELL_NETSTRING_OK)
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

/* False dominates an unknown in a conjunction. */
static fact_truth_t clause_test(const shell_dep_graph_t *g,
                                const sg_effect_clause_t *c,
                                const effect_fact_t *fact, sg_error_t *error) {
  fact_truth_t result = path_test(g, fact->file, c);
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
 * the same policy-plan limit. Check the limit before visiting any candidate. */
#define SG_EFFECT_MAX_VISITS (UINT32_C(1) << 22)

static void consider(sg_effect_result_t *best, int *rank,
                     const sg_effect_step_t *step, fact_truth_t truth,
                     uint32_t first, uint32_t second) {
  if (truth == FACT_NO)
    return;
  sg_verdict_t verdict =
      truth == FACT_YES ? step->rule.outcome : SG_VERDICT_REVIEW;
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
                               .second_edge = second};
}

sg_error_t sg_effect_eval(const sg_effect_plan_t *plan,
                          const shell_dep_graph_t *graph,
                          sg_effect_result_t *out) {
  sg_effect_result_t best = {.status = SG_EFFECT_NO_MATCH};
  int rank = -1;
  uint32_t visits = 0;
  sg_error_t error = SG_OK;
  for (size_t p = 0; p < plan->count; ++p) {
    const sg_effect_step_t *step = &plan->steps[p];
    if (step->rank < rank ||
        (step->rank == rank && best.status == SG_EFFECT_MATCH))
      break;
    for (uint32_t i = 0; i < graph->edge_count; ++i) {
      if (++visits > SG_EFFECT_MAX_VISITS)
        return SG_ERR_TRUNC;
      effect_fact_t a;
      if (!project(graph, i, step->rule.first.kind, &a))
        continue;
      fact_truth_t first = clause_test(graph, &step->rule.first, &a, &error);
      if (error != SG_OK)
        return error;
      if (first == FACT_NO)
        continue;
      if (step->rule.second.kind == SG_EFFECT_NONE) {
        consider(&best, &rank, step, first, i, UINT32_MAX);
        if (first == FACT_YES)
          goto done; /* No later rule can contribute a stronger outcome. */
        continue;
      }
      for (uint32_t j = 0; j < graph->edge_count; ++j) {
        if (++visits > SG_EFFECT_MAX_VISITS)
          return SG_ERR_TRUNC;
        effect_fact_t b;
        if (j == i || !project(graph, j, step->rule.second.kind, &b))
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
        consider(&best, &rank, step, truth, i, j);
        if (truth == FACT_YES)
          goto done;
      }
    }
  }
done:
  *out = best;
  return SG_OK;
}
