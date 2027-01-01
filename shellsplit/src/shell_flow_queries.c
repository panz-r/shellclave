#include "shell_avl_index_internal.h"
#include "shell_builtin_internal.h"
#include "shell_dep_metadata_internal.h"
#include "shell_depgraph_internal.h"
#include "shell_flow_adjacency_internal.h"
#include "shell_flow_budget_internal.h"
#include "shell_flow_program_internal.h"
#include "shell_netstring.h"
#include "shell_reached_positional_internal.h"
#include "shell_umask_internal.h"
#include "shell_word_internal.h"

#include "shell_bits_internal.h"

#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
#include "../tests/test_source_scans.h"
#define ORIGIN_WORK(kind) shellsplit_test_metadata_charge(kind)
#else
#define ORIGIN_WORK(kind) ((void)0)
#endif

/* Each query owns only the live range of this bitmap. Ignore padding
 * in the last byte; callers need not clear out-of-graph bits. */
static inline SHELL_NONNULL(1) unsigned flow_live_bits(
    const shell_flow_point_set_t *set, unsigned byte, unsigned length,
    unsigned tail) {
  unsigned bits = set->bits[byte];
  if (tail && byte + 1u == length)
    bits &= (1u << tail) - 1u;
  return bits;
}

static inline SHELL_NONNULL(1, 2, 3) void flow_push_unseen(uint8_t *seen,
                                                           uint16_t *pending,
                                                           uint16_t *count,
                                                           uint16_t id) {
  uint8_t bit = (uint8_t)(1u << (id % 8u));
  if (!(seen[id / 8u] & bit)) {
    seen[id / 8u] |= bit;
    pending[(*count)++] = id;
  }
}

static inline SHELL_NONNULL(1, 2) void flow_cursor_begin(
    shell_flow_cursor_t *cursor, const shell_flow_graph_t *graph,
    const shell_flow_reverse_t *reverse) {
  cursor->graph = graph;
  cursor->reverse = reverse;
  cursor->count = 0;
  cursor->previous = SHELL_FLOW_NO_POINT;
  memset(cursor->seen, 0, (graph->point_count + 7u) / 8u);
}

void shell_flow_cursor_init(shell_flow_cursor_t *cursor,
                            const shell_flow_graph_t *graph, uint16_t start) {
  flow_cursor_begin(cursor, graph, NULL);
  flow_push_unseen(cursor->seen, cursor->pending, &cursor->count, start);
}

static SHELL_NONNULL(1, 2) void flow_cursor_seed(shell_flow_cursor_t *cursor,
                                                 const uint16_t *roots,
                                                 uint16_t root_count) {
  while (root_count)
    flow_push_unseen(cursor->seen, cursor->pending, &cursor->count,
                     roots[--root_count]);
}

void shell_flow_cursor_init_roots(shell_flow_cursor_t *cursor,
                                  const shell_flow_graph_t *graph,
                                  const uint16_t *roots, uint16_t root_count) {
  flow_cursor_begin(cursor, graph, NULL);
  flow_cursor_seed(cursor, roots, root_count);
}

void shell_flow_cursor_init_reverse(shell_flow_cursor_t *cursor,
                                    const shell_flow_graph_t *graph,
                                    const shell_flow_reverse_t *reverse,
                                    const uint16_t *roots,
                                    uint16_t root_count) {
  flow_cursor_begin(cursor, graph, reverse);
  flow_cursor_seed(cursor, roots, root_count);
}

uint16_t shell_flow_cursor_next(shell_flow_cursor_t *cursor,
                                bool follow_previous) {
  if (follow_previous && cursor->previous != SHELL_FLOW_NO_POINT) {
    shell_flow_adjacency_t adjacent =
        cursor->reverse ? shell_flow_incoming(cursor->reverse, cursor->previous)
                        : shell_flow_outgoing(cursor->graph, cursor->previous);
    while (adjacent.count)
      flow_push_unseen(cursor->seen, cursor->pending, &cursor->count,
                       adjacent.points[--adjacent.count]);
  }
  cursor->previous =
      cursor->count ? cursor->pending[--cursor->count] : SHELL_FLOW_NO_POINT;
  return cursor->previous;
}

static SHELL_NONNULL(1, 2) bool walk_cursor(shell_flow_cursor_t *cursor,
                                            shell_flow_visit_fn visit,
                                            void *context) {
  bool follow = true;
  for (;;) {
    uint16_t id = shell_flow_cursor_next(cursor, follow);
    if (id == SHELL_FLOW_NO_POINT)
      return true;
    shell_flow_visit_t action = visit(id, &cursor->graph->points[id], context);
    if (action == SHELL_FLOW_STOP)
      return false;
    follow = action != SHELL_FLOW_CUT;
  }
}

bool shell_flow_walk(const shell_flow_graph_t *graph, uint16_t start,
                     shell_flow_visit_fn visit, void *context) {
  shell_flow_cursor_t cursor;
  shell_flow_cursor_init(&cursor, graph, start);
  return walk_cursor(&cursor, visit, context);
}

_Static_assert(2u * SHELL_FLOW_MAX_POINTS <= UINT16_MAX,
               "reverse edge offsets must fit uint16_t");

/* Both builds use identical CSR cursor storage, original IDs, and row order.
 * The restricted build never examines the edges of an excluded source. */
static inline SHELL_NONNULL(1, 4) void flow_reverse_record(
    const shell_flow_graph_t *graph, uint16_t from,
    const shell_flow_point_set_t *universe, shell_flow_reverse_t *out,
    bool fill) {
  const shell_flow_point_t *point = &graph->points[from];
  for (uint8_t edge = 0; edge < point->successor_count; ++edge) {
    uint16_t to = point->successor[edge];
    if (universe && !shell_flow_point_contains(universe, to))
      continue;
    if (fill)
      out->predecessors[out->offsets[to]++] = from;
    else
      ++out->offsets[to + 1u];
  }
}

static inline SHELL_NONNULL(1, 3) void flow_reverse_pass(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *universe,
    shell_flow_reverse_t *out, bool fill) {
  uint16_t n = graph->point_count;
  if (!universe) {
    for (uint16_t from = 0; from < n; ++from)
      flow_reverse_record(graph, from, NULL, out, fill);
    return;
  }
  unsigned bytes = (n + 7u) / 8u, tail = n % 8u;
  for (unsigned byte = 0; byte < bytes; ++byte)
    for (unsigned bits = flow_live_bits(universe, byte, bytes, tail); bits;
         bits &= bits - 1u)
      flow_reverse_record(graph, (uint16_t)(8u * byte + shell_ctz32(bits)),
                          universe, out, fill);
}

static inline SHELL_NONNULL(1, 3) void flow_reverse_build(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *universe,
    shell_flow_reverse_t *out) {
  uint16_t n = graph->point_count;
  uint16_t *offset = out->offsets;
  memset(offset, 0, (n + 1u) * sizeof(*offset));
  flow_reverse_pass(graph, universe, out, false);
  for (uint16_t v = 1; v <= n; ++v)
    offset[v] += offset[v - 1u];
  flow_reverse_pass(graph, universe, out, true);
  /* Each cursor now equals the end of its segment. Shift the ends back to
   * their boundary slots, avoiding a separate per-point cursor array. */
  memmove(offset + 1, offset, n * sizeof(*offset));
  offset[0] = 0;
}

void shell_flow_reverse_build(const shell_flow_graph_t *graph,
                              shell_flow_reverse_t *out) {
  flow_reverse_build(graph, NULL, out);
}

void shell_flow_reverse_build_within(const shell_flow_graph_t *graph,
                                     const shell_flow_point_set_t *universe,
                                     shell_flow_reverse_t *out) {
  flow_reverse_build(graph, universe, out);
}

enum { FLOW_SEARCH_BUDGET_EXHAUSTED = SHELL_FLOW_NO_POINT - 1u };
_Static_assert(SHELL_FLOW_MAX_POINTS < FLOW_SEARCH_BUDGET_EXHAUSTED,
               "budget exhaustion is outside the point domain");

/* The caller seeds seen and pending together. The plain index inlines this
 * with no cuts so the ordinary edge loop does not test a second bitmap. */
static inline SHELL_NONNULL(1, 3, 4) uint16_t
    flow_forward_search(const shell_flow_graph_t *graph,
                        const shell_flow_point_set_t *cuts, uint8_t *seen,
                        uint16_t *pending, uint16_t count,
                        const shell_flow_point_set_t *targets,
                        const shell_flow_edge_cuts_t *edge_cuts,
                        uint32_t *remaining) {
  while (count) {
    if (remaining) {
      if (!*remaining)
        return FLOW_SEARCH_BUDGET_EXHAUSTED;
      --*remaining;
    }
    uint16_t at = pending[--count];
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
    shellsplit_test_metadata_charge(SHELLSPLIT_TEST_WORK_FLOW_FORWARD_VISIT);
#endif
    if (targets && shell_flow_point_contains(targets, at))
      return at;
    shell_flow_adjacency_t adjacent = shell_flow_outgoing(graph, at);
    for (uint16_t e = 0; e < adjacent.count; ++e) {
      uint16_t next = adjacent.points[e];
      if ((!cuts || !shell_flow_point_contains(cuts, next)) &&
          (!edge_cuts || !shell_flow_point_contains(&edge_cuts->edge[e], at)))
        flow_push_unseen(seen, pending, &count, next);
    }
  }
  return SHELL_FLOW_NO_POINT;
}

static inline SHELL_NONNULL(1) uint16_t
    flow_reaches_after_edge(const shell_flow_graph_t *graph, uint16_t start,
                            uint16_t target, const shell_flow_edge_cuts_t *cuts,
                            uint32_t *remaining) {
  shell_flow_adjacency_t next = shell_flow_outgoing(graph, start);
  if (!next.count)
    return SHELL_FLOW_NO_POINT;
  if (remaining) {
    if (!*remaining)
      return FLOW_SEARCH_BUDGET_EXHAUSTED;
    --*remaining;
  }
  uint16_t pending[SHELL_FLOW_MAX_POINTS], count = 0;
  shell_flow_point_set_t seen;
  memset(seen.bits, 0, (graph->point_count + 7u) / 8u);
  for (uint8_t e = 0; e < next.count; ++e)
    if (!cuts || !shell_flow_point_contains(&cuts->edge[e], start)) {
      if (next.points[e] == target)
        return target;
      flow_push_unseen(seen.bits, pending, &count, next.points[e]);
    }
  if (!count)
    return SHELL_FLOW_NO_POINT;
  shell_flow_point_set_t targets;
  memset(targets.bits, 0, (graph->point_count + 7u) / 8u);
  shell_flow_point_insert(&targets, target);
  return flow_forward_search(graph, NULL, seen.bits, pending, count, &targets,
                             cuts, remaining);
}

bool shell_flow_reaches_after_edge(const shell_flow_graph_t *graph,
                                   uint16_t start, uint16_t target) {
  return flow_reaches_after_edge(graph, start, target, NULL, NULL) !=
         SHELL_FLOW_NO_POINT;
}

bool shell_flow_reaches_after_edge_cut(const shell_flow_graph_t *graph,
                                       uint16_t start, uint16_t target,
                                       const shell_flow_edge_cuts_t *cuts) {
  return flow_reaches_after_edge(graph, start, target, cuts, NULL) !=
         SHELL_FLOW_NO_POINT;
}

void shell_flow_forward_index(const shell_flow_graph_t *graph, uint16_t start,
                              shell_flow_point_set_t *out) {
  memset(out->bits, 0, (graph->point_count + 7u) / 8u);
  uint16_t pending[SHELL_FLOW_MAX_POINTS], count = 0;
  flow_push_unseen(out->bits, pending, &count, start);
  (void)flow_forward_search(graph, NULL, out->bits, pending, count, NULL, NULL,
                            NULL);
}

uint16_t shell_flow_find_reached(const shell_flow_graph_t *graph,
                                 uint16_t start,
                                 const shell_flow_point_set_t *targets) {
  if (shell_flow_point_contains(targets, start))
    return start;
  shell_flow_point_set_t seen;
  memset(seen.bits, 0, (graph->point_count + 7u) / 8u);
  uint16_t pending[SHELL_FLOW_MAX_POINTS], count = 0;
  flow_push_unseen(seen.bits, pending, &count, start);
  return flow_forward_search(graph, NULL, seen.bits, pending, count, targets,
                             NULL, NULL);
}

bool shell_flow_point_sets_equal(const shell_flow_graph_t *graph,
                                 const shell_flow_point_set_t *a,
                                 const shell_flow_point_set_t *b) {
  unsigned bytes = graph->point_count / 8u, tail = graph->point_count % 8u;
  return !memcmp(a->bits, b->bits, bytes) &&
         (!tail || !((a->bits[bytes] ^ b->bits[bytes]) & ((1u << tail) - 1u)));
}

void shell_flow_point_union(const shell_flow_graph_t *graph,
                            shell_flow_point_set_t *set,
                            const shell_flow_point_set_t *other) {
  unsigned n = (graph->point_count + 7u) / 8u;
  for (unsigned i = 0; i < n; ++i)
    set->bits[i] |= other->bits[i];
}

/* Point sets can have byte alignment. Native words are used only on
 * wholly live byte ranges, and are never read through a misaligned cast. */
static inline SHELL_NONNULL(1) uint64_t
    flow_bitmap_word(const shell_flow_point_set_t *set, unsigned byte) {
  uint64_t word;
  memcpy(&word, set->bits + byte, sizeof(word));
  return word;
}

/* A native word is nonzero. Its first point is in bitmap byte order. */
static inline uint16_t flow_first_word_point(uint64_t word, unsigned byte) {
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
  return (uint16_t)(byte * 8u + shell_ctz64(word));
#else
  const unsigned char *bits = (const unsigned char *)&word;
  while (!*bits) {
    ++bits;
    ++byte;
  }
  return (uint16_t)(byte * 8u + shell_ctz32(*bits));
#endif
}

uint16_t shell_flow_first_intersection(const shell_flow_graph_t *graph,
                                       const shell_flow_point_set_t *a,
                                       const shell_flow_point_set_t *b) {
  unsigned length = (graph->point_count + 7u) / 8u;
  unsigned complete = graph->point_count / 8u;
  unsigned byte = 0;
  /* Skip empty words even from byte-aligned point sets. Never load a
   * partial final byte as part of a word: its padding is not a point. */
  for (; byte + sizeof(uint64_t) <= complete; byte += sizeof(uint64_t)) {
    ORIGIN_WORK(SHELLSPLIT_TEST_WORK_FLOW_INTERSECTION_WORD);
    uint64_t common = flow_bitmap_word(a, byte) & flow_bitmap_word(b, byte);
    if (common)
      return flow_first_word_point(common, byte);
  }
  for (; byte < length; ++byte) {
    unsigned common = a->bits[byte] & b->bits[byte];
    if (common) {
      unsigned point = byte * 8u + shell_ctz32(common);
      return point < graph->point_count ? (uint16_t)point : SHELL_FLOW_NO_POINT;
    }
  }
  return SHELL_FLOW_NO_POINT;
}

bool shell_flow_cut_root_witness(const shell_flow_graph_t *graph,
                                 const shell_flow_point_set_t *roots,
                                 const shell_flow_point_set_t *cuts,
                                 const shell_flow_point_set_t *targets,
                                 uint16_t *witness) {
  unsigned bytes = (graph->point_count + 7u) / 8u;
  unsigned complete = graph->point_count / 8u, byte = 0u;
  uint16_t candidate = SHELL_FLOW_NO_POINT;
  for (; byte + sizeof(uint64_t) <= complete; byte += sizeof(uint64_t)) {
    uint64_t word = flow_bitmap_word(targets, byte);
    if (cuts)
      word &= ~flow_bitmap_word(cuts, byte);
    if (word) {
      candidate = flow_first_word_point(word, byte);
      break;
    }
  }
  if (candidate == SHELL_FLOW_NO_POINT)
    for (; byte < bytes; ++byte) {
      unsigned bits =
          flow_live_bits(targets, byte, bytes, graph->point_count % 8u);
      if (cuts)
        bits &= (unsigned)~cuts->bits[byte];
      if (bits) {
        candidate = (uint16_t)(byte * 8u + shell_ctz32(bits));
        break;
      }
    }
  if (candidate != SHELL_FLOW_NO_POINT &&
      !shell_flow_point_contains(roots, candidate))
    return false;
  *witness = candidate;
  return true;
}

/* Keep the original ordered literal operands in the same pass used to
 * certify the comparison. Consumers need no additional dependency walk. */
static SHELL_NONNULL(1, 2) void flow_literal_comparison_operands(
    const shell_dep_graph_t *dep, shell_flow_file_comparison_operands_t *out) {
  memset(out->doc, SHELL_FLOW_NO_OWNER, sizeof out->doc);
  for (uint16_t e = 0; e < dep->edge_count; ++e) {
    const shell_dep_edge_t *edge = &dep->edges[e];
    if (edge->type != SHELL_EDGE_FILE_LEFT &&
        edge->type != SHELL_EDGE_FILE_RIGHT)
      continue;
    if (shell_flow_literal_test_document(&dep->nodes[edge->to]))
      out->doc[edge->type == SHELL_EDGE_FILE_RIGHT][edge->from] =
          (uint8_t)edge->to;
  }
}

/* A selected owner has only one relevant metadata role. Compound and
 * builtin forms need the signed orientation proof; the single-primary
 * passive shapes already carry their original predicate. */
static inline SHELL_NONNULL(1) unsigned flow_file_metadata_kind(
    const shell_dep_cmd_t *cmd, bool include_certified) {
  if (cmd->kind == SHELL_COMMAND_CONDITIONAL) {
    if (cmd->conditional_operand_count == 1 &&
        shell_conditional_file(cmd->conditional_predicate))
      return SHELL_DEP_TEST_FILE_UNARY;
    if (cmd->conditional_operand_count == 2 &&
        shell_dep_conditional_file_comparison(cmd->conditional_predicate))
      return SHELL_DEP_TEST_FILE_COMPARISON;
  }
  return include_certified
             ? shell_dep_test_file_kind(cmd->status_file_test_polarity)
             : 0;
}

static inline unsigned
flow_file_metadata_edge_kind(shell_dep_edge_type_t type) {
  return type == SHELL_EDGE_FILE_TEST      ? SHELL_DEP_TEST_FILE_UNARY
         : type == SHELL_EDGE_FILE_COMPARE ? SHELL_DEP_TEST_FILE_COMPARISON
                                           : 0;
}

static SHELL_NONNULL(1, 2) bool flow_literal_metadata_edge(
    const shell_dep_graph_t *dep, const shell_dep_edge_t *edge,
    const shell_flow_file_comparison_operands_t *operands,
    bool source_literal) {
  const shell_dep_node_t *node = &dep->nodes[edge->to];
  if (edge->type == SHELL_EDGE_FILE_COMPARE)
    return operands->doc[0][edge->to] != SHELL_FLOW_NO_OWNER &&
           operands->doc[1][edge->to] != SHELL_FLOW_NO_OWNER &&
           !node->file_comparison.empty_operands;
  return source_literal
             ? shell_flow_literal_test_document(node)
             : !(node->doc.flags & (SHELL_DEP_DOC_FLAG_DYNAMIC_NAME |
                                    SHELL_DEP_DOC_FLAG_EXPANSION_FAILED));
}

enum { FLOW_FILE_METADATA_GROUP = 1u << 2 };

static inline SHELL_NONNULL(1) bool flow_file_metadata_group(
    const shell_dep_cmd_t *cmd, unsigned kinds) {
  return (kinds & FLOW_FILE_METADATA_GROUP) &&
         shell_dep_test_file_group(cmd->status_file_test_polarity);
}

static inline SHELL_NONNULL(1, 2, 3, 7) void flow_file_observation_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_point_set_t *reached, unsigned kinds,
    shell_flow_file_comparison_operands_t *operands, bool include_certified,
    shell_flow_file_predicate_index_t *out) {
  if (operands)
    flow_literal_comparison_operands(dep, operands);
  memset(out->point, 0xff, dep->node_count * sizeof out->point[0]);
  memset(out->edge, 0xff, dep->node_count * sizeof out->edge[0]);
  bool any = false;
  shell_flow_owner_set_t explicit_lanes = {0};
  for (uint16_t at = 0; at < flow->point_count; ++at) {
    const shell_flow_point_t *point = &flow->points[at];
    if ((point->kind != SHELL_FLOW_PREDICATE &&
         !(include_certified && point->kind == SHELL_FLOW_INVOKE)) ||
        !shell_flow_point_contains(reached, at))
      continue;
    const shell_dep_cmd_t *cmd = &dep->nodes[point->owner].cmd;
    if (!(flow_file_metadata_kind(cmd, include_certified) & kinds) &&
        !flow_file_metadata_group(cmd, kinds) &&
        !((kinds & FLOW_FILE_METADATA_GROUP) &&
          ((point->kind == SHELL_FLOW_PREDICATE &&
            cmd->conditional_status_covered) ||
           (point->kind == SHELL_FLOW_INVOKE &&
            cmd->status_builtin_return != SHELL_DEP_RETURN_UNPROVED))))
      continue;
    out->point[point->owner] = at;
    any = true;
  }
  if (!any)
    return;

  for (uint16_t e = 0; e < dep->edge_count; ++e) {
    const shell_dep_edge_t *test = &dep->edges[e];
    unsigned kind = flow_file_metadata_edge_kind(test->type);
    if (!(kind & kinds) || out->point[test->from] == SHELL_FLOW_NO_POINT)
      continue;
    if ((kinds & FLOW_FILE_METADATA_GROUP) &&
        (test->flags & SHELL_DEP_EDGE_FLAG_METADATA_LANES))
      shell_flow_owner_insert(&explicit_lanes, (uint8_t)test->from);
    if (kind !=
        flow_file_metadata_kind(&dep->nodes[test->from].cmd, include_certified))
      continue;
    if (flow_literal_metadata_edge(dep, test, operands,
                                   flow->points[out->point[test->from]].kind ==
                                       SHELL_FLOW_INVOKE))
      out->edge[test->from] = e;
  }
  for (uint32_t owner = 0; owner < dep->node_count; ++owner)
    if (out->edge[owner] == UINT16_MAX &&
        (out->point[owner] == SHELL_FLOW_NO_POINT ||
         (!flow_file_metadata_group(&dep->nodes[owner].cmd, kinds) &&
          !shell_flow_owner_contains(&explicit_lanes, (uint8_t)owner))))
      out->point[owner] = SHELL_FLOW_NO_POINT;
}

void shell_flow_file_predicate_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_point_set_t *reached,
    shell_flow_file_predicate_index_t *out) {
  flow_file_observation_index_build(
      dep, flow, reached, SHELL_DEP_TEST_FILE_UNARY, NULL, false, out);
}

void shell_flow_file_test_index_build(const shell_dep_graph_t *dep,
                                      const shell_flow_graph_t *flow,
                                      const shell_flow_point_set_t *reached,
                                      shell_flow_file_predicate_index_t *out) {
  flow_file_observation_index_build(dep, flow, reached,
                                    SHELL_DEP_TEST_FILE_UNARY, NULL, true, out);
}

void shell_flow_file_comparison_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_point_set_t *reached,
    shell_flow_file_predicate_index_t *out,
    shell_flow_file_comparison_operands_t *operands) {
  flow_file_observation_index_build(
      dep, flow, reached, SHELL_DEP_TEST_FILE_COMPARISON, operands, false, out);
}

void shell_flow_file_test_comparison_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_point_set_t *reached,
    shell_flow_file_predicate_index_t *out,
    shell_flow_file_comparison_operands_t *operands) {
  flow_file_observation_index_build(
      dep, flow, reached, SHELL_DEP_TEST_FILE_COMPARISON, operands, true, out);
}

void shell_flow_file_metadata_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_point_set_t *reached,
    shell_flow_file_predicate_index_t *out,
    shell_flow_file_comparison_operands_t *operands) {
  flow_file_observation_index_build(dep, flow, reached,
                                    SHELL_DEP_TEST_FILE_UNARY |
                                        SHELL_DEP_TEST_FILE_COMPARISON |
                                        FLOW_FILE_METADATA_GROUP,
                                    operands, true, out);
}

uint8_t shell_flow_file_predicate_edge_status(const shell_dep_cmd_t *cmd,
                                              const shell_flow_point_t *point,
                                              uint8_t edge) {
  uint8_t status = shell_flow_predicate_edge_status(point, edge);
  return cmd->pipeline_negated != cmd->conditional_negated
             ? shell_status_invert(status)
             : status;
}

static inline SHELL_NONNULL(1) uint8_t
    flow_file_metadata_body_coverage(const shell_dep_cmd_t *cmd) {
  unsigned lane = shell_dep_test_file_lane(cmd->status_file_test_polarity);
  return lane == SHELL_DEP_TEST_FILE_SUCCESS_ONLY   ? SHELL_STATUS_SUCCESS
         : lane == SHELL_DEP_TEST_FILE_FAILURE_ONLY ? SHELL_STATUS_FAILURE
                                                    : SHELL_STATUS_EITHER;
}

static inline SHELL_NONNULL(1) bool flow_file_metadata_body_negated(
    const shell_dep_cmd_t *cmd) {
  return cmd->conditional_operand_count ? cmd->conditional_negated
                                        : cmd->status_file_test_polarity < 0;
}

static SHELL_NONNULL(1) uint8_t
    flow_file_metadata_group_truth(const shell_dep_cmd_t *cmd) {
  unsigned group = shell_dep_test_file_group(cmd->status_file_test_polarity);
  return group == SHELL_DEP_TEST_FILE_ALL_TRUE    ? SHELL_STATUS_SUCCESS
         : group == SHELL_DEP_TEST_FILE_ALL_FALSE ? SHELL_STATUS_FAILURE
                                                  : 0;
}

static SHELL_NONNULL(1) uint8_t
    flow_file_metadata_group_lane(const shell_dep_cmd_t *cmd) {
  return cmd->status_file_test_polarity > 0 ? SHELL_STATUS_SUCCESS
                                            : SHELL_STATUS_FAILURE;
}

uint8_t shell_flow_file_metadata_body_results(const shell_dep_cmd_t *cmd,
                                              uint8_t wanted) {
  uint8_t group_truth = flow_file_metadata_group_truth(cmd);
  if (group_truth)
    return wanted & group_truth ? flow_file_metadata_group_lane(cmd) : 0;
  uint8_t body = flow_file_metadata_body_negated(cmd)
                     ? shell_status_invert(wanted)
                     : wanted;
  return body & flow_file_metadata_body_coverage(cmd);
}

uint8_t shell_flow_file_test_edge_status(const shell_dep_cmd_t *cmd,
                                         const shell_flow_graph_t *flow,
                                         uint16_t at, uint8_t edge) {
  const shell_flow_point_t *point = &flow->points[at];
  if (point->kind == SHELL_FLOW_PREDICATE) {
    uint8_t status = shell_flow_predicate_edge_status(point, edge);
    if (cmd->pipeline_negated)
      status = shell_status_invert(status);
    uint8_t group_truth = flow_file_metadata_group_truth(cmd);
    if (group_truth)
      return status == flow_file_metadata_group_lane(cmd) ? group_truth : 0;
    if (status & ~flow_file_metadata_body_coverage(cmd))
      return 0;
    return flow_file_metadata_body_negated(cmd) ? shell_status_invert(status)
                                                : status;
  }
  bool raw_success =
      flow->points[point->successor[edge]].kind == SHELL_FLOW_RETURN_SUCCESS;
  uint8_t group_truth = flow_file_metadata_group_truth(cmd);
  if (group_truth) {
    uint8_t body = raw_success ? SHELL_STATUS_SUCCESS : SHELL_STATUS_FAILURE;
    return body == flow_file_metadata_group_lane(cmd) ? group_truth : 0;
  }
  /* These ports precede leading !. Only the test argv's internal ! has
   * already changed what the raw return says about its metadata check. */
  return raw_success == (cmd->status_file_test_polarity > 0)
             ? SHELL_STATUS_SUCCESS
             : SHELL_STATUS_FAILURE;
}

static uint8_t flow_metadata_lane_truth(uint32_t lanes, uint8_t body) {
  /* A shared status edge can certify a primary only when both possible
   * body outcomes imply the same truth for that occurrence. */
  unsigned success =
      (lanes / SHELL_DEP_EDGE_FLAG_METADATA_TRUE_ON_SUCCESS) & 3u;
  unsigned failure =
      (lanes / SHELL_DEP_EDGE_FLAG_METADATA_TRUE_ON_FAILURE) & 3u;
  if (body == SHELL_STATUS_SUCCESS)
    return (uint8_t)success;
  if (body == SHELL_STATUS_FAILURE)
    return (uint8_t)failure;
  return body == SHELL_STATUS_EITHER ? (uint8_t)(success & failure) : 0;
}

uint8_t shell_flow_file_observation_edge_status(
    const shell_dep_cmd_t *cmd, const shell_dep_edge_t *observation,
    const shell_flow_graph_t *flow, uint16_t at, uint8_t edge) {
  uint32_t lanes = observation->flags & SHELL_DEP_EDGE_FLAG_METADATA_LANES;
  if (!lanes)
    return shell_flow_file_test_edge_status(cmd, flow, at, edge);
  const shell_flow_point_t *point = &flow->points[at];
  uint8_t body;
  if (point->kind == SHELL_FLOW_INVOKE) {
    body =
        flow->points[point->successor[edge]].kind == SHELL_FLOW_RETURN_SUCCESS
            ? SHELL_STATUS_SUCCESS
            : SHELL_STATUS_FAILURE;
  } else {
    body = shell_flow_predicate_edge_status(point, edge);
    if (cmd->pipeline_negated)
      body = shell_status_invert(body);
  }
  return flow_metadata_lane_truth(lanes, body);
}

bool shell_flow_file_observation_cuts(const shell_dep_cmd_t *cmd,
                                      const shell_dep_edge_t *observation,
                                      const shell_flow_graph_t *flow,
                                      uint16_t at, uint8_t outcomes,
                                      shell_flow_edge_cuts_t *cuts) {
  /* There are exactly two cut planes. A terminal point and a lane whose
   * status cannot prove the observation leave the accumulated set intact. */
  bool any = false;
  unsigned successors = flow->points[at].successor_count;
  if (successors) {
    uint8_t status =
        shell_flow_file_observation_edge_status(cmd, observation, flow, at, 0);
    if (status && !(status & ~outcomes)) {
      shell_flow_point_insert(&cuts->edge[0], at);
      any = true;
    }
  }
  if (successors > 1u) {
    uint8_t status =
        shell_flow_file_observation_edge_status(cmd, observation, flow, at, 1);
    if (status && !(status & ~outcomes)) {
      shell_flow_point_insert(&cuts->edge[1], at);
      any = true;
    }
  }
  return any;
}

uint16_t shell_flow_setup_completion_point(const shell_flow_graph_t *graph,
                                           uint16_t setup) {
  const shell_flow_point_t *at = &graph->points[setup];
  uint16_t successor = at->successor[0];
  const shell_flow_point_t *completion = &graph->points[successor];
  /* Passive pipeline setup has separate effective-status ports even
   * when both ports return the same mask. A sibling owns neither setup. */
  if (completion->kind == SHELL_FLOW_PIPELINE_STATUS) {
    if (at->successor_count != SHELL_FLOW_PIPE_SETUP_EDGE_COUNT ||
        successor == at->successor[SHELL_FLOW_PIPE_SETUP_FAILURE_EDGE])
      return SHELL_FLOW_NO_POINT;
    const shell_flow_point_t *failed =
        &graph->points[at->successor[SHELL_FLOW_PIPE_SETUP_FAILURE_EDGE]];
    return failed->kind == SHELL_FLOW_PIPELINE_STATUS &&
                   failed->owner == completion->owner
               ? successor
               : SHELL_FLOW_NO_POINT;
  }
  if (completion->owner != at->owner)
    return SHELL_FLOW_NO_POINT;
  switch (completion->kind) {
  case SHELL_FLOW_INVOKE:
  case SHELL_FLOW_PREDICATE:
  case SHELL_FLOW_SCOPE_ENTRY:
  case SHELL_FLOW_SETUP_COMPLETE:
  case SHELL_FLOW_STATUS_CASE:
    return successor;
  default:
    return SHELL_FLOW_NO_POINT;
  }
}

uint16_t
shell_flow_entry_positional_invocation(const shell_flow_graph_t *flow) {
  uint16_t at = flow->points[SHELL_FLOW_ENTRY_ID].successor[0];
  if (flow->points[at].kind == SHELL_FLOW_FILE_SETUP)
    at = shell_flow_setup_completion_point(flow, at);
  return at != SHELL_FLOW_NO_POINT && flow->points[at].kind == SHELL_FLOW_INVOKE
             ? at
             : SHELL_FLOW_NO_POINT;
}

/* A raw predecessor is already immediately adjacent in the retained CFG.
 * Its lexical scope may complete through status-transparent brace lists,
 * but not through a subshell, a branch, or a status-transforming wrapper. */
static SHELL_NONNULL(1, 2) bool flow_status_reaches_scope(
    const shell_dep_graph_t *graph, const shell_flow_graph_t *flow,
    uint8_t owner, uint8_t observer) {
  uint8_t expected = flow->owner_parent[observer];
  for (uint8_t outer = flow->owner_parent[owner]; outer != expected;) {
    if (!outer || outer > owner)
      return false;
    uint8_t group = outer - 1u;
    const shell_dep_node_t *node = &graph->nodes[group];
    if (node->type != SHELL_NODE_GROUP ||
        node->group.kind != SHELL_GROUP_BRACE ||
        node->group.pipeline_negation_count ||
        node->group.pipeline_time_mode != SHELL_PIPE_TIME_NONE ||
        node->group.status_file_redirections)
      return false;
    owner = group;
    outer = flow->owner_parent[owner];
  }
  return true;
}

static SHELL_NONNULL(1, 2, 3) uint8_t
    flow_direct_status_producer(const shell_dep_graph_t *depgraph,
                                const shell_flow_graph_t *flow,
                                const shell_flow_reverse_t *reverse,
                                uint16_t at) {
  const shell_flow_point_t *point = &flow->points[at];

  /* One certified literal setup belongs to the case itself. Its success
   * preserves the incoming byte; the failing path cannot see this point. */
  uint16_t begin = reverse->offsets[at], end = reverse->offsets[at + 1u];
  while (end == begin + 1u) {
    uint16_t prior = reverse->predecessors[begin];
    const shell_flow_point_t *guard = &flow->points[prior];
    if (guard->kind != SHELL_FLOW_STATUS_CASE || guard->owner != point->owner ||
        guard->successor[0] != at)
      break;
    at = prior;
    begin = reverse->offsets[at];
    end = reverse->offsets[at + 1u];
  }
  if (end == begin + 1u) {
    uint16_t candidate = reverse->predecessors[begin];
    const shell_flow_point_t *setup = &flow->points[candidate];
    if (setup->kind == SHELL_FLOW_FILE_SETUP && setup->owner == point->owner &&
        shell_flow_setup_completion_point(flow, candidate) == at) {
      begin = reverse->offsets[candidate];
      end = reverse->offsets[candidate + 1u];
    }
  }

  uint8_t owner = SHELL_FLOW_NO_OWNER;
  for (uint16_t i = begin; i < end; ++i) {
    const shell_flow_point_t *raw = &flow->points[reverse->predecessors[i]];
    if ((raw->kind != SHELL_FLOW_RETURN_SUCCESS &&
         raw->kind != SHELL_FLOW_RETURN_FAILURE) ||
        (owner != SHELL_FLOW_NO_OWNER && raw->owner != owner))
      return SHELL_FLOW_NO_OWNER;
    const shell_dep_cmd_t *cmd = &depgraph->nodes[raw->owner].cmd;
    if (!flow_status_reaches_scope(depgraph, flow, raw->owner, point->owner) ||
        cmd->pipeline_negated || cmd->status_pipeline)
      return SHELL_FLOW_NO_OWNER;
    owner = raw->owner;
  }
  return owner;
}

uint8_t shell_flow_status_case_producer(const shell_dep_graph_t *depgraph,
                                        const shell_flow_graph_t *flow,
                                        const shell_flow_reverse_t *reverse,
                                        uint16_t at) {
  return flow->points[at].kind == SHELL_FLOW_STATUS_CASE
             ? flow_direct_status_producer(depgraph, flow, reverse, at)
             : SHELL_FLOW_NO_OWNER;
}

bool shell_flow_raw_status_byte(const shell_dep_graph_t *dep,
                                const shell_flow_graph_t *flow, uint16_t at,
                                uint8_t *byte) {
  const shell_flow_point_t *point = &flow->points[at];
  if (point->kind == SHELL_FLOW_RETURN_SUCCESS) {
    *byte = 0u;
    return true;
  }
  if (point->kind == SHELL_FLOW_RETURN_FAILURE &&
      shell_dep_raw_one_return(&dep->nodes[point->owner].cmd)) {
    *byte = 1u;
    return true;
  }
  return false;
}

bool shell_flow_sair_raw_status_byte(const shell_dep_graph_t *dep,
                                     uint8_t owner, uint8_t *byte) {
  if (!dep->sair_source || owner >= dep->node_count ||
      dep->nodes[owner].type != SHELL_NODE_CMD ||
      !dep->nodes[owner].execution_ordinal ||
      dep->sair_operation_count > SHELL_SAIR_MAX_OPERATIONS ||
      !dep->sair_operations)
    return false;
  const shell_dep_cmd_t *cmd = &dep->nodes[owner].cmd;
  if (cmd->kind == SHELL_COMMAND_CONDITIONAL &&
      cmd->conditional_truth != SHELL_CONDITIONAL_UNKNOWN &&
      !cmd->conditional_unresolved && !cmd->conditional_arithmetic_unresolved) {
    *byte = cmd->conditional_truth == SHELL_CONDITIONAL_TRUE ? 0u : 1u;
    return true;
  }
  if (cmd->kind == SHELL_COMMAND_ARITHMETIC &&
      cmd->arithmetic_truth != SHELL_ARITHMETIC_UNKNOWN) {
    *byte = cmd->arithmetic_truth == SHELL_ARITHMETIC_NONZERO ? 0u : 1u;
    return true;
  }
  if (cmd->abstract_predicate_truth != SHELL_CONDITIONAL_UNKNOWN) {
    *byte = cmd->abstract_predicate_truth == SHELL_CONDITIONAL_TRUE ? 0u : 1u;
    return true;
  }
  for (uint32_t j = 0; j < dep->sair_operation_count; ++j) {
    const shell_sair_operation_t *op = &dep->sair_operations[j];
    if (op->kind != SHELL_SAIR_COMMAND_OCCURRENCE || op->index != owner)
      continue;
    if (op->detail && op->detail <= 256u) {
      *byte = (uint8_t)(op->detail - 1u);
      return true;
    }
    if (j + 1u < dep->sair_operation_count) {
      const shell_sair_operation_t *predicate = &dep->sair_operations[j + 1u];
      if (predicate->kind == SHELL_SAIR_PREDICATE_EVALUATION &&
          predicate->index == dep->nodes[owner].execution_ordinal &&
          (predicate->detail == SHELL_CONDITIONAL_TRUE ||
           predicate->detail == SHELL_CONDITIONAL_FALSE)) {
        bool raw = (predicate->detail == SHELL_CONDITIONAL_TRUE) ^
                   !!(cmd->pipeline_negation_count & 1u);
        *byte = raw ? 0u : 1u;
        return true;
      }
    }
    break;
  }
  return false;
}

bool shell_flow_sair_function_result(const shell_dep_graph_t *dep,
                                     uint32_t call_operation,
                                     shell_sair_function_result_t *result) {
  *result = (shell_sair_function_result_t){0};
  if (!dep->sair_source || !dep->sair_operations ||
      dep->sair_operation_count > SHELL_SAIR_MAX_OPERATIONS ||
      call_operation >= dep->sair_operation_count)
    return false;
  const shell_sair_operation_t *call = &dep->sair_operations[call_operation];
  if (call->kind != SHELL_SAIR_FUNCTION_CALL)
    return false;
  unsigned depth = 1u;
  for (uint32_t j = call_operation + 1u; j < dep->sair_operation_count; ++j) {
    const shell_sair_operation_t *op = &dep->sair_operations[j];
    if (op->kind == SHELL_SAIR_FUNCTION_CALL)
      ++depth;
    else if (op->kind == SHELL_SAIR_FUNCTION_RETURN && !--depth) {
      if (op->index != call->index ||
          op->source_offset != call->source_offset ||
          op->source_length != call->source_length || op->detail > 256u)
        return false;
      uint16_t aggregate = (uint16_t)op->detail;
      uint32_t status_operation = j;
      bool tested = false;
      if (j + 1u < dep->sair_operation_count) {
        const shell_sair_operation_t *next = &dep->sair_operations[j + 1u];
        if (next->kind == SHELL_SAIR_FUNCTION_STATUS) {
          if (next->source_offset != op->source_offset ||
              next->source_length != op->source_length ||
              next->before_ordinal != op->before_ordinal || !next->index)
            return false;
          tested = (next->index & 1u) != 0u;
          if (aggregate && tested)
            aggregate = aggregate == 1u ? 2u : 1u;
          if (next->detail != aggregate)
            return false;
          status_operation = j + 1u;
        } else if (next->kind == SHELL_SAIR_FUNCTION_PREDICATE) {
          if (next->index != op->source_offset ||
              next->before_ordinal != op->before_ordinal || !aggregate ||
              (next->detail != SHELL_CONDITIONAL_TRUE &&
               next->detail != SHELL_CONDITIONAL_FALSE))
            return false;
          tested = true;
          bool passed = next->detail == SHELL_CONDITIONAL_TRUE;
          if (passed != (aggregate == 1u))
            aggregate = passed ? 1u : 2u;
          status_operation = j + 1u;
        }
      }
      *result = (shell_sair_function_result_t){
          .return_operation = j,
          .status_operation = status_operation,
          .raw_byte = op->detail ? (uint8_t)(op->detail - 1u) : 0u,
          .raw_known = op->detail != 0,
          .aggregate_byte = aggregate ? (uint8_t)(aggregate - 1u) : 0u,
          .aggregate_known = aggregate != 0u,
          .directly_tested = tested};
      return true;
    }
  }
  return false;
}

bool shell_flow_sair_binding_scope(const shell_dep_graph_t *dep,
                                   uint32_t assignment,
                                   shell_sair_binding_scope_t *out) {
  *out = (shell_sair_binding_scope_t){
      .write_call_operation = SHELL_SAIR_NO_SELECTION,
      .binding_call_operation = SHELL_SAIR_NO_SELECTION,
      .declaration_assignment = SHELL_SAIR_NO_SELECTION};
  if (!dep->sair_source || !dep->sair_operations || !dep->scalar_assignments ||
      assignment >= dep->scalar_assignment_count ||
      dep->sair_operation_count > SHELL_SAIR_MAX_OPERATIONS)
    return false;
  uint32_t variable = dep->scalar_assignments[assignment].variable_index;
  /* Only the selected variable's scope chain is needed. No directory
   * indexed by script size, command count or unrelated variable names. */
  enum { MAX_ACTIVE = SHELL_SAIR_MAX_ACTIVE_FUNCTIONS };
  uint32_t calls[MAX_ACTIVE];
  struct {
    uint32_t call, declaration;
  } locals[MAX_ACTIVE];
  unsigned depth = 0, local_count = 0;
  for (uint32_t j = 0; j < dep->sair_operation_count; ++j) {
    const shell_sair_operation_t *op = &dep->sair_operations[j];
    if (op->kind == SHELL_SAIR_FUNCTION_CALL) {
      if (depth == MAX_ACTIVE)
        return false;
      calls[depth++] = j;
    } else if (op->kind == SHELL_SAIR_FUNCTION_RETURN) {
      if (!depth ||
          (local_count && locals[local_count - 1u].call == calls[depth - 1u]))
        return false;
      --depth;
    } else if (op->kind == SHELL_SAIR_LOCAL_SAVE && op->index == variable) {
      if (!depth || local_count == MAX_ACTIVE ||
          (local_count && locals[local_count - 1u].call == calls[depth - 1u]))
        return false;
      locals[local_count].call = calls[depth - 1u];
      locals[local_count++].declaration = op->detail;
    } else if (op->kind == SHELL_SAIR_SCALAR_ASSIGNMENT ||
               op->kind == SHELL_SAIR_LOCAL_RESTORE ||
               op->kind == SHELL_SAIR_LOCAL_BINDING ||
               op->kind == SHELL_SAIR_PRINTF_STORE ||
               op->kind == SHELL_SAIR_ARITHMETIC_STORE ||
               op->kind == SHELL_SAIR_ARITHMETIC_FOR_STORE ||
               op->kind == SHELL_SAIR_GETOPTS_STORE) {
      if (op->index >= dep->scalar_assignment_count)
        return false;
      if (dep->scalar_assignments[op->index].variable_index != variable)
        continue;
      bool restoring = op->kind == SHELL_SAIR_LOCAL_RESTORE;
      if (restoring &&
          (!local_count || !depth ||
           locals[local_count - 1u].declaration + 1u != op->detail ||
           locals[local_count - 1u].call != calls[depth - 1u]))
        return false;
      if (op->index == assignment) {
        out->write_call_operation =
            depth ? calls[depth - 1u] : SHELL_SAIR_NO_SELECTION;
        if (local_count) {
          out->binding_call_operation = locals[local_count - 1u].call;
          out->declaration_assignment = locals[local_count - 1u].declaration;
        }
        out->restoring = restoring;
        return true;
      }
      if (restoring)
        --local_count;
    }
  }
  return false;
}

bool shell_flow_sair_printf_store_scope(
    const shell_dep_graph_t *dep, uint32_t owner,
    const shell_dep_scalar_assignment_t **event,
    shell_sair_binding_scope_t *scope) {
  *event = NULL;
  if (!dep->sair_source || !dep->sair_operations || !dep->scalar_assignments ||
      owner >= dep->node_count ||
      dep->sair_operation_count > SHELL_SAIR_MAX_OPERATIONS)
    return false;
  for (uint32_t j = 0; j + 1u < dep->sair_operation_count; ++j) {
    const shell_sair_operation_t *command = &dep->sair_operations[j];
    if (command->kind != SHELL_SAIR_COMMAND_OCCURRENCE ||
        command->index != owner)
      continue;
    const shell_sair_operation_t *store = &dep->sair_operations[j + 1u];
    if (store->kind != SHELL_SAIR_PRINTF_STORE || command->detail != 1u ||
        store->source_offset != command->source_offset ||
        store->source_length != command->source_length ||
        store->before_ordinal != command->before_ordinal + 1u ||
        store->index >= dep->scalar_assignment_count ||
        !shell_flow_sair_binding_scope(dep, store->index, scope))
      return false;
    *event = &dep->scalar_assignments[store->index];
    return (*event)->value != NULL && !scope->restoring;
  }
  return false;
}

bool shell_flow_sair_visit_printf_store_scopes(
    const shell_dep_graph_t *dep, shell_sair_printf_store_visitor_t visit,
    void *context) {
  if (!dep->sair_source || !dep->sair_operations ||
      dep->sair_operation_count > SHELL_SAIR_MAX_OPERATIONS)
    return false;
  enum { CAPACITY = SHELL_MAX_GROUPS * SHELL_SAIR_MAX_ACTIVE_FUNCTIONS };
  uint16_t active[SHELL_MAX_GROUPS] = {0};
  uint32_t calls[SHELL_SAIR_MAX_ACTIVE_FUNCTIONS];
  unsigned bases[SHELL_SAIR_MAX_ACTIVE_FUNCTIONS];
  struct {
    uint32_t variable, call, declaration;
    uint16_t prior;
  } saves[CAPACITY];
  unsigned depth = 0, count = 0;
  for (uint32_t j = 0; j < dep->sair_operation_count; ++j) {
    const shell_sair_operation_t *op = &dep->sair_operations[j];
    switch (op->kind) {
    case SHELL_SAIR_FUNCTION_CALL:
      if (depth == SHELL_SAIR_MAX_ACTIVE_FUNCTIONS)
        return false;
      bases[depth] = count;
      calls[depth++] = j;
      break;
    case SHELL_SAIR_FUNCTION_RETURN:
      if (!depth || count != bases[depth - 1u])
        return false;
      --depth;
      break;
    case SHELL_SAIR_LOCAL_SAVE: {
      if (!depth || count == CAPACITY || op->index >= SHELL_MAX_GROUPS ||
          op->detail >= dep->scalar_assignment_count)
        return false;
      uint16_t prior = active[op->index];
      if (prior && saves[prior - 1u].call == calls[depth - 1u])
        return false;
      saves[count].variable = op->index;
      saves[count].declaration = op->detail;
      saves[count].call = calls[depth - 1u];
      saves[count].prior = prior;
      active[op->index] = (uint16_t)++count;
      break;
    }
    case SHELL_SAIR_LOCAL_RESTORE: {
      if (!depth || count <= bases[depth - 1u] ||
          op->index >= dep->scalar_assignment_count)
        return false;
      unsigned v = dep->scalar_assignments[op->index].variable_index;
      if (v >= SHELL_MAX_GROUPS || active[v] != count ||
          saves[count - 1u].variable != v ||
          saves[count - 1u].declaration + 1u != op->detail)
        return false;
      active[v] = saves[--count].prior;
      break;
    }
    case SHELL_SAIR_PRINTF_STORE: {
      if (!j || op->index >= dep->scalar_assignment_count)
        return false;
      const shell_sair_operation_t *command = &dep->sair_operations[j - 1u];
      const shell_dep_scalar_assignment_t *event =
          &dep->scalar_assignments[op->index];
      if (command->kind != SHELL_SAIR_COMMAND_OCCURRENCE ||
          command->index >= dep->node_count || command->detail != 1u ||
          command->source_offset != op->source_offset ||
          command->source_length != op->source_length ||
          command->before_ordinal + 1u != op->before_ordinal ||
          event->variable_index >= SHELL_MAX_GROUPS || !event->value)
        return false;
      shell_sair_binding_scope_t scope = {
          .write_call_operation =
              depth ? calls[depth - 1u] : SHELL_SAIR_NO_SELECTION,
          .binding_call_operation = SHELL_SAIR_NO_SELECTION,
          .declaration_assignment = SHELL_SAIR_NO_SELECTION};
      unsigned slot = active[event->variable_index];
      if (slot) {
        scope.binding_call_operation = saves[slot - 1u].call;
        scope.declaration_assignment = saves[slot - 1u].declaration;
      }
      if (!visit(command->index, event, &scope, context))
        return false;
      break;
    }
    default:
      break;
    }
  }
  return !depth && !count;
}

bool shell_flow_sair_getopts_scope_index_build(
    const shell_dep_graph_t *dep, shell_sair_getopts_scope_index_t *out) {
  memset(out, 0, sizeof *out);
  if (!dep->sair_source || !dep->sair_operations ||
      dep->sair_operation_count > SHELL_SAIR_MAX_OPERATIONS ||
      dep->node_count > SHELL_DEP_MAX_NODES)
    return false;
  _Static_assert(SHELL_SAIR_MAX_OPERATIONS < UINT16_MAX,
                 "biased SAIR activation ID");
  struct {
    uint32_t owner, saved;
    uint16_t call, slot;
    bool local;
  } stack[SHELL_SAIR_MAX_ACTIVE_FUNCTIONS];
  shell_flow_owner_set_t seen = {0};
  unsigned depth = 0;
  uint32_t cursor = dep->entry_fresh_getopts_cursor ? 1u : 0u;
  for (uint32_t j = 0; j < dep->sair_operation_count; ++j) {
    const shell_sair_operation_t *op = &dep->sair_operations[j];
    switch (op->kind) {
    case SHELL_SAIR_FUNCTION_CALL:
      if (depth == SHELL_SAIR_MAX_ACTIVE_FUNCTIONS)
        goto failed;
      stack[depth].owner = op->index;
      stack[depth].call = (uint16_t)(j + 1u);
      stack[depth].local = false;
      stack[depth].slot = 0u;
      ++depth;
      break;
    case SHELL_SAIR_FUNCTION_RETURN:
      if (!depth || stack[depth - 1u].owner != op->index ||
          stack[depth - 1u].local)
        goto failed;
      --depth;
      break;
    case SHELL_SAIR_GETOPTS_LOCAL_RESET:
      if (!depth || stack[depth - 1u].owner != op->index || op->detail != 1u)
        goto failed;
      if (!stack[depth - 1u].local) {
        stack[depth - 1u].saved = cursor;
        stack[depth - 1u].local = true;
      }
      cursor = 1u;
      break;
    case SHELL_SAIR_GETOPTS_RESTART:
      if (!depth || stack[depth - 1u].owner != op->index ||
          !stack[depth - 1u].local || op->detail != 1u)
        goto failed;
      cursor = 1u;
      break;
    case SHELL_SAIR_GETOPTS_LOCAL_RESTORE:
      if (!depth || stack[depth - 1u].owner != op->index ||
          !stack[depth - 1u].local || op->detail)
        goto failed;
      cursor = stack[depth - 1u].saved;
      stack[depth - 1u].local = false;
      break;
    case SHELL_SAIR_COMMAND_OCCURRENCE:
      if (op->index >= dep->node_count ||
          shell_flow_owner_contains(&seen, (uint8_t)op->index))
        goto failed;
      shell_flow_owner_insert(&seen, (uint8_t)op->index);
      if (depth) {
        if (!stack[depth - 1u].slot)
          stack[depth - 1u].slot = (uint16_t)(op->index + 1u);
        out->call_by_owner[op->index] = stack[depth - 1u].call;
        out->slot_by_owner[op->index] = stack[depth - 1u].slot;
      }
      break;
    case SHELL_SAIR_GETOPTS_STEP: {
      if (!depth || !j || !cursor || !(op->detail & UINT16_MAX) ||
          (op->detail >> 16) >= UINT16_MAX)
        goto failed;
      const shell_sair_operation_t *command = &dep->sair_operations[j - 1u];
      if (command->kind != SHELL_SAIR_COMMAND_OCCURRENCE ||
          command->index >= dep->node_count ||
          command->before_ordinal != op->index ||
          command->before_ordinal + 1u != op->before_ordinal ||
          command->source_offset != op->source_offset ||
          command->source_length != op->source_length ||
          shell_dep_getopts_form(&dep->nodes[command->index].cmd) ==
              SHELL_DEP_GETOPTS_NOT_PARENT)
        goto failed;
      out->incoming_index[command->index] = (uint16_t)((cursor >> 16) + 1u);
      out->incoming_offset[command->index] = (uint16_t)cursor;
      cursor = op->detail;
      break;
    }
    default:
      break;
    }
  }
  if (!depth)
    return true;
failed:
  memset(out, 0, sizeof *out);
  return false;
}

bool shell_flow_sair_request_trace_build(const shell_dep_graph_t *dep,
                                         shell_sair_request_trace_t *out) {
  memset(out, 0, sizeof *out);
  if (dep->status != SHELL_DEP_STATUS_OK || dep->entry_fixed_errexit ||
      !dep->sair_source ||
      (dep->sair_operation_count && !dep->sair_operations) ||
      dep->sair_operation_count > SHELL_SAIR_MAX_OPERATIONS ||
      dep->node_count > SHELL_DEP_MAX_NODES)
    return false;
  shell_flow_owner_set_t seen = {0};
  uint32_t previous = 0;
  for (uint32_t j = 0; j < dep->sair_operation_count; ++j) {
    const shell_sair_operation_t *op = &dep->sair_operations[j];
    if (op->kind != SHELL_SAIR_COMMAND_OCCURRENCE)
      continue;
    if (op->index >= dep->node_count ||
        shell_flow_owner_contains(&seen, (uint8_t)op->index) ||
        !op->before_ordinal || op->before_ordinal < previous ||
        op->detail > 256u)
      goto failed;
    const shell_dep_node_t *node = &dep->nodes[op->index];
    if (node->type != SHELL_NODE_CMD ||
        node->execution_ordinal != op->before_ordinal ||
        node->cmd.execution_excluded || node->cmd.backgrounded ||
        node->cmd.status_shell_exit != SHELL_DEP_SHELL_EXIT_NONE)
      goto failed;
    previous = op->before_ordinal;
    uint8_t owner = (uint8_t)op->index;
    shell_flow_owner_insert(&seen, owner);
    out->owners[out->count++] = owner;
    out->raw_by_owner[owner] = (uint16_t)op->detail;
    if (node->cmd.kind == SHELL_COMMAND_SIMPLE && node->cmd.token_count &&
        !node->cmd.has_redirections && node->cmd.effective_command_known &&
        node->cmd.effective_command_wrapper == SHELL_DEP_COMMAND_DIRECT &&
        node->cmd.pipe_stdin_source == UINT32_MAX &&
        node->cmd.pipe_stdout_target == UINT32_MAX)
      shell_flow_owner_insert(&out->standalone, owner);
  }
  /* Every command represented by the completed bounded graph must occur
   * once in this trace. No lexical body or unmodeled candidate is dropped. */
  for (uint32_t j = 0; j < dep->node_count; ++j)
    if (dep->nodes[j].type == SHELL_NODE_CMD &&
        !shell_flow_owner_contains(&seen, (uint8_t)j))
      goto failed;
  return true;
failed:
  memset(out, 0, sizeof *out);
  return false;
}

bool shell_flow_sair_sparse_array_index_build(
    const shell_dep_graph_t *dep, shell_sair_sparse_array_index_t *out) {
  memset(out, 0, sizeof *out);
  if (!dep->entry_plain_indexed_array_target || !dep->sair_source ||
      !dep->sair_operations || !dep->sair_operation_count ||
      dep->sair_operation_count > SHELL_SAIR_MAX_OPERATIONS ||
      dep->node_count > SHELL_DEP_MAX_NODES)
    return false;
  shell_dep_sparse_literal_array_t array;
  if (!shell_dep_sparse_array_marker_replay(dep->sair_source,
                                            dep->sair_source_len, 1u,
                                            &dep->sair_operations[0], &array))
    return false;
  out->name = array.name;
  out->name_length = array.name_length;
  out->count = array.count;
  for (unsigned j = 0; j < array.count; ++j)
    out->keys[j] = array.entries[j].key;
  for (uint32_t j = 1u; j < dep->sair_operation_count; ++j) {
    const shell_sair_operation_t *op = &dep->sair_operations[j];
    if (op->kind == SHELL_SAIR_SPARSE_ARRAY_REPLACE)
      goto failed;
    if (op->kind != SHELL_SAIR_COMMAND_OCCURRENCE)
      continue;
    if (op->index >= dep->node_count || out->end[op->index])
      goto failed;
    out->begin[op->index] = (uint16_t)shell_sair_observation_begin(dep, j);
    out->end[op->index] = (uint16_t)j;
  }
  out->dep = dep;
  return true;
failed:
  memset(out, 0, sizeof *out);
  return false;
}
bool shell_flow_sair_sparse_array_element_key(
    const shell_sair_sparse_array_index_t *index, uint32_t owner,
    unsigned token, uint64_t *key, bool *present) {
  const shell_dep_graph_t *dep = index->dep;
  if (!dep || owner >= dep->node_count ||
      dep->nodes[owner].type != SHELL_NODE_CMD || !token ||
      token >= dep->nodes[owner].cmd.token_count || !index->end[owner])
    return false;
  const shell_dep_cmd_t *cmd = &dep->nodes[owner].cmd;
  const shell_sair_operation_t *selected = NULL;
  for (uint16_t j = index->begin[owner]; j < index->end[owner]; ++j) {
    const shell_sair_operation_t *op = &dep->sair_operations[j];
    if (op->kind != SHELL_SAIR_SPARSE_ARRAY_ELEMENT_READ ||
        dep->sair_source + op->source_offset != cmd->tokens[token] ||
        op->source_length != cmd->token_lens[token])
      continue;
    if (selected || op->before_ordinal != dep->nodes[owner].execution_ordinal)
      return false;
    selected = op;
  }
  if (!selected)
    return false;
  *key = ((uint64_t)(selected->detail & UINT32_C(0x7fffffff)) << 32) |
         selected->index;
  *present = (selected->detail & UINT32_C(0x80000000)) != 0u;
  return true;
}

void shell_flow_status_guard_index_build(const shell_dep_graph_t *dep,
                                         const shell_flow_graph_t *flow,
                                         const shell_flow_reverse_t *reverse,
                                         shell_flow_status_guard_index_t *out) {
  memset(out->head, 0, sizeof out->head);
  uint8_t used = 0;
  for (uint16_t at = flow->point_count; at--;) {
    const shell_flow_point_t *point = &flow->points[at];
    uint8_t byte, edge;
    if (point->kind == SHELL_FLOW_STATUS_CASE) {
      byte = point->case_status_value;
      edge = 1u;
    } else if (point->kind == SHELL_FLOW_PREDICATE &&
               point->successor_count == 2u) {
      bool equal_on_success;
      if (!shell_dep_exact_status_guard(&dep->nodes[point->owner].cmd, &byte,
                                        &equal_on_success))
        continue;
      edge = equal_on_success ? 0u : 1u;
    } else {
      continue;
    }
    uint8_t producer = flow_direct_status_producer(dep, flow, reverse, at);
    if (producer == SHELL_FLOW_NO_OWNER)
      continue;
    out->guard[used] =
        (shell_flow_status_guard_t){at, producer, out->head[byte], edge};
    out->head[byte] = ++used;
  }
}

void shell_flow_command_index_build(const shell_flow_graph_t *graph,
                                    const shell_flow_point_set_t *reached,
                                    shell_flow_command_index_t *out) {
  uint16_t invocations = 0, successes = 0, failures = 0, setups = 0;
  uint16_t async = 0;
  memset(out->anchored, 0, sizeof out->anchored);
  memset(out->invoked, 0, sizeof out->invoked);
  memset(out->invocation_anchors, 0, sizeof out->invocation_anchors);
  memset(out->setup_status, 0, sizeof out->setup_status);
  /* The builder emits at most one point per indexed phase and owner. */
  for (uint16_t i = 0; i < graph->point_count; ++i) {
    const shell_flow_point_t *point = &graph->points[i];
    uint8_t kind = point->kind;
    if (kind == SHELL_FLOW_ASYNC_LAUNCH) {
      if (shell_flow_point_contains(reached, i))
        out->async_launch[async++] = i;
      continue;
    }
    bool anchor = kind == SHELL_FLOW_INVOKE || kind == SHELL_FLOW_FILE_SETUP;
    if (anchor) {
      uint8_t owner = point->owner;
      uint8_t bit = (uint8_t)(1u << (owner % 8u));
      out->anchored[owner / 8u] |= bit;
      if (kind == SHELL_FLOW_INVOKE)
        out->invocation_anchors[owner / 8u] |= bit;
    } else if (kind != SHELL_FLOW_RETURN_SUCCESS &&
               kind != SHELL_FLOW_RETURN_FAILURE)
      continue;
    bool can_reach = shell_flow_point_contains(reached, i);
    if (kind == SHELL_FLOW_FILE_SETUP)
      out->setup_status[point->owner] =
          can_reach ? SHELL_FLOW_SETUP_REACHED : SHELL_FLOW_SETUP_UNREACHED;
    if (!can_reach)
      continue;
    if (kind == SHELL_FLOW_INVOKE) {
      out->invoked[point->owner / 8u] |= (uint8_t)(1u << (point->owner % 8u));
      out->invocation[invocations++] = i;
    } else if (kind == SHELL_FLOW_RETURN_SUCCESS)
      out->success[successes++] = i;
    else if (kind == SHELL_FLOW_RETURN_FAILURE)
      out->failure[failures++] = i;
    else
      out->setup[setups++] = i;
  }
  out->invocation_count = invocations;
  out->success_count = successes;
  out->failure_count = failures;
  out->setup_count = setups;
  out->async_launch_count = async;
}

bool shell_flow_project_owners(const shell_flow_graph_t *graph,
                               const uint16_t *points, uint16_t count,
                               const shell_flow_owner_set_t *owners,
                               shell_flow_point_set_t *out) {
  bool any = false;
  for (uint16_t i = 0; i < count; ++i) {
    uint16_t id = points[i];
    if (shell_flow_owner_contains(owners, graph->points[id].owner)) {
      shell_flow_point_insert(out, id);
      any = true;
    }
  }
  return any;
}

void shell_flow_aux_edit_index_build(const shell_dep_graph_t *dep,
                                     shell_flow_aux_edit_index_t *out) {
  /* FD witnesses use 3..9, leaving zero available for a missing operand.
   * Keep their independent close slot until a move's pair is checked. */
  enum { AMBIGUOUS = 1u << 12 };
  bool path_opens = dep->status == SHELL_DEP_STATUS_OK && !dep->sair_source &&
                    dep->input_opens_captured && dep->output_opens_captured;
  uint16_t binding[SHELL_DEP_MAX_NODES] = {0};
  memset(out->packed, 0, dep->node_count);
  memset(&out->opaque, 0, sizeof out->opaque);
  for (uint32_t j = 0; j < dep->edge_count; ++j) {
    const shell_dep_edge_t *edge = &dep->edges[j];
    shell_flow_path_open_witness_t open;
    if (path_opens && shell_flow_path_open_witness(dep, edge, &open) &&
        dep->nodes[open.owner].type == SHELL_NODE_CMD &&
        dep->nodes[open.owner].cmd.status_persistent_single_aux_edit ==
            SHELL_DEP_AUX_EDIT_REBIND &&
        open.fd >= 3u && shell_dep_setup_fd(open.fd)) {
      /* A read-write open can publish both directions of the same
       * source occurrence; a second document cannot certify a sole open. */
      uint16_t encoded = (uint16_t)((open.document << 4) | open.fd);
      uint16_t *bits = &binding[open.owner];
      *bits = !*bits || *bits == encoded ? encoded : AMBIGUOUS;
      continue;
    }
    uint32_t owner = edge->from;
    if (owner != edge->to || edge->dir != SHELL_DIR_FORWARD ||
        dep->nodes[owner].type != SHELL_NODE_CMD ||
        !dep->nodes[owner].cmd.status_persistent_single_aux_edit)
      continue;
    if (edge->source_fd < 3u || !shell_dep_setup_fd(edge->source_fd))
      continue;
    uint16_t *bits = &binding[owner];
    if (edge->type == SHELL_EDGE_FD_CLOSE && !edge->flags &&
        edge->target_fd == SHELL_DEP_FD_NONE) {
      *bits |= *bits & 0x0f00u ? AMBIGUOUS : (uint16_t)edge->source_fd << 8;
    } else if (edge->type == SHELL_EDGE_FD_OPEN &&
               edge->flags == SHELL_DEP_EDGE_FLAG_FD_OPEN_DUP &&
               edge->target_fd >= 3u && shell_dep_setup_fd(edge->target_fd) &&
               edge->source_fd != edge->target_fd) {
      *bits |= *bits & 0xffu ? AMBIGUOUS
                             : edge->source_fd | (uint16_t)edge->target_fd << 4;
    }
  }
  for (uint32_t owner = 0; owner < dep->node_count; ++owner) {
    const shell_dep_node_t *node = &dep->nodes[owner];
    if (node->type != SHELL_NODE_CMD ||
        !node->cmd.status_persistent_parent_setup)
      continue;
    uint16_t bits = binding[owner];
    if (node->cmd.status_persistent_single_aux_edit ==
            SHELL_DEP_AUX_EDIT_PRESERVE &&
        !bits) {
      out->packed[owner] = 8u; /* The rebind payload occupies 1..7. */
      continue;
    }
    if (!bits || (bits & AMBIGUOUS)) {
      shell_flow_owner_insert(&out->opaque, (uint8_t)owner);
      continue;
    }
    unsigned kind = node->cmd.status_persistent_single_aux_edit;
    if (kind == SHELL_DEP_AUX_EDIT_REBIND) {
      /* A nonzero payload in the otherwise unused NONE lane. */
      out->packed[owner] = (uint8_t)((bits & 0xfu) - 2u);
      continue;
    }
    unsigned src = bits & 0xfu, dst = (bits >> 4) & 0xfu;
    unsigned closed = (bits >> 8) & 0xfu;
    if (kind == SHELL_DEP_AUX_EDIT_CLOSE
            ? closed && !src
            : src && dst &&
                  (kind == SHELL_DEP_AUX_EDIT_MOVE ? closed == src : !closed))
      out->packed[owner] = (uint8_t)((kind << 6) | ((dst ? dst - 3u : 0) << 3) |
                                     ((src ? src : closed) - 3u));
    else
      shell_flow_owner_insert(&out->opaque, (uint8_t)owner);
  }
}

shell_flow_aux_edit_t
shell_flow_aux_edit(const shell_flow_aux_edit_index_t *index, uint8_t owner) {
  unsigned packed = index->packed[owner];
  shell_dep_aux_edit_kind_t kind = (shell_dep_aux_edit_kind_t)(packed >> 6);
  if (packed == 8u)
    return (shell_flow_aux_edit_t){SHELL_DEP_AUX_EDIT_PRESERVE,
                                   SHELL_DEP_FD_NONE, SHELL_DEP_FD_NONE};
  if (!kind && packed)
    return (shell_flow_aux_edit_t){SHELL_DEP_AUX_EDIT_REBIND, SHELL_DEP_FD_NONE,
                                   packed + 2u};
  return (shell_flow_aux_edit_t){
      .kind = kind,
      .source_fd = kind ? (packed & 7u) + 3u : SHELL_DEP_FD_NONE,
      .target_fd = kind >= SHELL_DEP_AUX_EDIT_COPY ? ((packed >> 3) & 7u) + 3u
                                                   : SHELL_DEP_FD_NONE};
}

/* When anchors is supplied, unnamed bits are unmodeled, not absent.
 * The reached bitmap is authoritative for all named invocation anchors. */
static inline SHELL_NONNULL(1) uint8_t
    flow_owner_next(const uint8_t *bits, const uint8_t *anchors, uint8_t start,
                    uint8_t limit) {
  if (start >= limit)
    return SHELL_FLOW_NO_OWNER;
  unsigned byte = start / 8u, bit = start % 8u;
  unsigned last = (limit - 1u) / 8u;
  for (; byte <= last; ++byte, bit = 0) {
    unsigned candidate = bits[byte];
    if (anchors)
      candidate |= (uint8_t)~anchors[byte];
    candidate &= 0xffu << bit;
    if (candidate) {
      unsigned owner = byte * 8u + shell_ctz32(candidate);
      return owner < limit ? (uint8_t)owner : SHELL_FLOW_NO_OWNER;
    }
  }
  return SHELL_FLOW_NO_OWNER;
}

uint8_t shell_flow_owner_next(const shell_flow_owner_set_t *set,
                              uint8_t start) {
  return flow_owner_next(set->bits, NULL, start, SHELL_DEP_MAX_NODES);
}

static SHELL_NONNULL(1, 2, 3, 5) void flow_editor_write_owners(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const uint16_t *points, uint16_t count, shell_flow_owner_set_t *out) {
  *out = (shell_flow_owner_set_t){0};
  for (uint16_t i = 0; i < count; ++i) {
    uint8_t owner = graph->points[points[i]].owner;
    if (dep->nodes[owner].cmd.status_editor_options & SHELL_EDITOR_WRITE_ALL)
      shell_flow_owner_insert(out, owner);
  }
}

void shell_flow_editor_write_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    shell_flow_editor_write_index_t *out) {
  flow_editor_write_owners(dep, graph, commands->success,
                           commands->success_count, &out->success);
  flow_editor_write_owners(dep, graph, commands->failure,
                           commands->failure_count, &out->failure);
}

uint8_t shell_flow_command_next_invoked(const shell_flow_command_index_t *index,
                                        uint8_t start) {
  return flow_owner_next(index->invoked, NULL, start, SHELL_DEP_MAX_NODES);
}

uint8_t
shell_flow_command_next_possible(const shell_flow_command_index_t *index,
                                 uint8_t start, uint8_t limit) {
  return flow_owner_next(index->invoked, index->invocation_anchors, start,
                         limit);
}

typedef enum {
  PIPE_MEMBER_ANY,
  PIPE_MEMBER_INVOKED,
  PIPE_MEMBER_PASSIVE,
} pipeline_member_t;

typedef struct {
  const uint16_t *points;
  uint16_t count;
} pipeline_phase_points_t;

static SHELL_NONNULL(1) pipeline_phase_points_t
    flow_pipeline_phase_points(const shell_flow_command_index_t *commands,
                               shell_flow_pipeline_phase_t phase) {
  switch (phase) {
  case SHELL_FLOW_PIPELINE_PHASE_RAW_SUCCESS:
    return (pipeline_phase_points_t){commands->success,
                                     commands->success_count};
  case SHELL_FLOW_PIPELINE_PHASE_RAW_FAILURE:
    return (pipeline_phase_points_t){commands->failure,
                                     commands->failure_count};
  case SHELL_FLOW_PIPELINE_PHASE_RAW_RETURN:
    return (pipeline_phase_points_t){commands->invocation,
                                     commands->invocation_count};
  default:
    return (pipeline_phase_points_t){commands->setup, commands->setup_count};
  }
}

static SHELL_NONNULL(3) void flow_pipeline_record_masking(
    uint8_t owner, uint8_t status, shell_flow_owner_set_t *possible,
    shell_flow_owner_set_t *proved) {
  if (status & SHELL_STATUS_SUCCESS)
    shell_flow_owner_insert(possible, owner);
  if (proved && status == SHELL_STATUS_SUCCESS)
    shell_flow_owner_insert(proved, owner);
}

typedef struct {
  uint16_t at[2];
  /* Immediate predecessors that certify the selected outcome. A shared
   * passive setup edge yields a possible port but no exclusive origin. */
  uint16_t from[2];
  uint8_t count;
} pipeline_completion_ports_t;

/* Follow only the ports of the chosen pipeline member; later recovery
 * in another stage or an enclosing AND-OR list never contributes. */
static SHELL_NONNULL(1, 2, 3) pipeline_completion_ports_t
    flow_pipeline_phase_ports(const shell_dep_graph_t *dep,
                              const shell_flow_graph_t *graph,
                              const shell_flow_point_t *point,
                              shell_flow_pipeline_phase_t phase,
                              pipeline_member_t member) {
  const shell_dep_node_t *node = &dep->nodes[point->owner];
  if (node->type != SHELL_NODE_CMD ||
      node->cmd.status_pipeline < SHELL_DEP_PIPE_STATUS_HEAD ||
      node->cmd.status_pipeline > SHELL_DEP_PIPE_STATUS_EITHER)
    return (pipeline_completion_ports_t){0};
  bool invoked = shell_dep_pipeline_invocation(&node->cmd);
  if (member == PIPE_MEMBER_INVOKED ? !invoked
                                    : member == PIPE_MEMBER_PASSIVE && invoked)
    return (pipeline_completion_ports_t){0};
  const shell_flow_point_t *invocation;
  if (phase == SHELL_FLOW_PIPELINE_PHASE_RAW_RETURN) {
    invocation = point;
  } else {
    unsigned edge =
        phase == SHELL_FLOW_PIPELINE_PHASE_SETUP_FAILURE &&
                point->successor_count == SHELL_FLOW_PIPE_SETUP_EDGE_COUNT
            ? SHELL_FLOW_PIPE_SETUP_FAILURE_EDGE
            : 0u;
    uint16_t next = point->successor[edge];
    if (phase != SHELL_FLOW_PIPELINE_PHASE_SETUP_SUCCESS || !invoked) {
      bool shared_setup = (phase == SHELL_FLOW_PIPELINE_PHASE_SETUP_SUCCESS ||
                           phase == SHELL_FLOW_PIPELINE_PHASE_SETUP_FAILURE) &&
                          point->successor_count == 1;
      uint16_t origin = shared_setup ? SHELL_FLOW_NO_POINT
                                     : (uint16_t)(point - graph->points);
      return (pipeline_completion_ports_t){
          .at = {next}, .from = {origin}, .count = 1};
    }
    invocation = &graph->points[next];
  }
  /* Both selected phases converge on an invocation, then up to two
   * raw returns. Their immediate successors carry the effective mask. */
  pipeline_completion_ports_t ports = {0};
  for (uint8_t j = 0; j < invocation->successor_count; ++j) {
    uint16_t raw = invocation->successor[j];
    ports.at[ports.count] = graph->points[raw].successor[0];
    ports.from[ports.count++] = raw;
  }
  return ports;
}

static SHELL_NONNULL(1, 2, 3) uint8_t
    flow_pipeline_phase_result(const shell_dep_graph_t *dep,
                               const shell_flow_graph_t *graph,
                               const shell_flow_point_t *point,
                               shell_flow_pipeline_phase_t phase,
                               pipeline_member_t member) {
  pipeline_completion_ports_t ports =
      flow_pipeline_phase_ports(dep, graph, point, phase, member);
  uint8_t status = 0;
  for (uint8_t j = 0; j < ports.count; ++j)
    status |= graph->points[ports.at[j]].returning_status;
  return status;
}

static SHELL_NONNULL(1, 2, 3, 6) void flow_pipeline_masked_phase(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    shell_flow_pipeline_phase_t phase, pipeline_member_t member,
    shell_flow_owner_set_t *out, shell_flow_owner_set_t *proved) {
  memset(out->bits, 0, sizeof out->bits);
  if (proved)
    memset(proved->bits, 0, sizeof proved->bits);
  pipeline_phase_points_t span = flow_pipeline_phase_points(commands, phase);
  for (uint16_t j = 0; j < span.count; ++j) {
    const shell_flow_point_t *point = &graph->points[span.points[j]];
    uint8_t status =
        flow_pipeline_phase_result(dep, graph, point, phase, member);
    flow_pipeline_record_masking(point->owner, status, out, proved);
  }
}

void shell_flow_pipeline_phase_status_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    shell_flow_pipeline_phase_t phase,
    shell_flow_pipeline_phase_status_t *out) {
  memset(out->normal_return, 0, sizeof out->normal_return);
  pipeline_phase_points_t span = flow_pipeline_phase_points(commands, phase);
  for (uint16_t j = 0; j < span.count; ++j) {
    const shell_flow_point_t *point = &graph->points[span.points[j]];
    out->normal_return[point->owner] =
        flow_pipeline_phase_result(dep, graph, point, phase, PIPE_MEMBER_ANY);
  }
}

void shell_flow_pipeline_masked_failures(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands, shell_flow_owner_set_t *out) {
  flow_pipeline_masked_phase(dep, graph, commands,
                             SHELL_FLOW_PIPELINE_PHASE_RAW_FAILURE,
                             PIPE_MEMBER_INVOKED, out, NULL);
}

void shell_flow_pipeline_masked_setup_failures(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands, shell_flow_owner_set_t *out) {
  flow_pipeline_masked_phase(dep, graph, commands,
                             SHELL_FLOW_PIPELINE_PHASE_SETUP_FAILURE,
                             PIPE_MEMBER_INVOKED, out, NULL);
}

void shell_flow_pipeline_masking_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    shell_flow_pipeline_failure_phase_t phase,
    shell_flow_pipeline_masking_t *out) {
  flow_pipeline_masked_phase(dep, graph, commands,
                             phase == SHELL_FLOW_PIPELINE_SETUP_FAILURE
                                 ? SHELL_FLOW_PIPELINE_PHASE_SETUP_FAILURE
                                 : SHELL_FLOW_PIPELINE_PHASE_RAW_FAILURE,
                             PIPE_MEMBER_INVOKED, &out->possible, &out->proved);
}

void shell_flow_pipeline_passive_setup_masking_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    shell_flow_pipeline_masking_t *out) {
  flow_pipeline_masked_phase(dep, graph, commands,
                             SHELL_FLOW_PIPELINE_PHASE_SETUP_FAILURE,
                             PIPE_MEMBER_PASSIVE, &out->possible, &out->proved);
}

static SHELL_NONNULL(1) uint8_t
    flow_pipeline_raw_body_returns(const shell_dep_cmd_t *cmd) {
  if (shell_dep_pipeline_invocation(cmd) || cmd->status_redirect_only)
    return 0;
  return shell_flow_returning_mask(
      shell_flow_predicate_flags(shell_flow_certified_local_truth(cmd), false));
}

/* A certified passive body has no invocation or its own CFG return
 * point. Project its parsed truth and the reached pipeline mask. Under
 * the fixed non-pipefail executor the body of a tail controls the
 * completion after setup; an upstream body does not. */
static SHELL_NONNULL(1) uint8_t
    flow_pipeline_passive_body_status(const shell_dep_cmd_t *cmd,
                                      uint8_t aggregate, uint8_t body_status) {
  if (!aggregate || !(flow_pipeline_raw_body_returns(cmd) & body_status))
    return 0;
  if (!shell_dep_pipeline_tail(cmd->status_pipeline))
    return aggregate;
  uint8_t returning =
      cmd->pipeline_negated ? shell_status_invert(body_status) : body_status;
  return aggregate & returning;
}

/* The certified source members of a run are consecutive among the command
 * status marks; intervening document/comparison owners carry no stages.
 * A tail determines the default (non-pipefail) result. Upstream predicates
 * keep the already composed pipeline status, irrespective of their result. */
static SHELL_NONNULL(1, 4) void flow_pipeline_passive_body_masking(
    const shell_dep_graph_t *dep, uint8_t owner, uint8_t aggregate,
    shell_flow_pipeline_masking_t *out) {
  for (;; ++owner) {
    const shell_dep_node_t *node = &dep->nodes[owner];
    if (node->type != SHELL_NODE_CMD)
      continue;
    const shell_dep_cmd_t *cmd = &node->cmd;
    bool tail = shell_dep_pipeline_tail(cmd->status_pipeline);
    uint8_t status =
        flow_pipeline_passive_body_status(cmd, aggregate, SHELL_STATUS_FAILURE);
    flow_pipeline_record_masking(owner, status, &out->possible, &out->proved);
    if (tail)
      break;
  }
}

/* Keep the census of reached completion ports in one place. A zero
 * status means the certified run has no completion in this closure. */
static SHELL_NONNULL(1, 2, 3, 4) uint8_t
    flow_pipeline_next_completion(const shell_flow_graph_t *graph,
                                  const shell_flow_point_set_t *reached,
                                  uint16_t *cursor, uint8_t *status,
                                  uint16_t *first_point) {
  while (*cursor < graph->point_count) {
    uint16_t at = (*cursor)++;
    const shell_flow_point_t *point = &graph->points[at];
    if (point->kind != SHELL_FLOW_PIPELINE_STATUS)
      continue;
    if (first_point)
      *first_point = at;
    uint8_t aggregate =
        shell_flow_point_contains(reached, at) ? point->returning_status : 0;
    /* All split ports for one head are consecutive in point layout,
     * including a setup-failure port with the same mask as a raw return. */
    while (*cursor < graph->point_count &&
           graph->points[*cursor].kind == SHELL_FLOW_PIPELINE_STATUS &&
           graph->points[*cursor].owner == point->owner) {
      at = (*cursor)++;
      if (shell_flow_point_contains(reached, at))
        aggregate |= graph->points[at].returning_status;
    }
    *status = aggregate;
    return point->owner;
  }
  return SHELL_FLOW_NO_OWNER;
}

void shell_flow_pipeline_passive_body_masking_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_point_set_t *reached, shell_flow_pipeline_masking_t *out) {
  memset(out, 0, sizeof *out);
  uint8_t aggregate;
  uint16_t cursor = 0;
  for (uint8_t head;
       (head = flow_pipeline_next_completion(
            graph, reached, &cursor, &aggregate, NULL)) != SHELL_FLOW_NO_OWNER;)
    if (aggregate)
      flow_pipeline_passive_body_masking(dep, head, aggregate, out);
}

static SHELL_NONNULL(1, 3) uint8_t
    flow_pipeline_mark_members(const shell_dep_graph_t *dep, uint8_t head,
                               uint8_t *head_by_owner) {
  for (uint8_t owner = head;; ++owner) {
    const shell_dep_node_t *node = &dep->nodes[owner];
    if (node->type != SHELL_NODE_CMD)
      continue;
    head_by_owner[owner] = head;
    if (shell_dep_pipeline_tail(node->cmd.status_pipeline))
      return owner;
  }
}

void shell_flow_pipeline_source_heads(const shell_dep_graph_t *dep,
                                      uint8_t *head_by_owner) {
  memset(head_by_owner, SHELL_FLOW_NO_OWNER, dep->node_count);
  for (uint32_t i = 0; i < dep->node_count; ++i) {
    const shell_dep_node_t *node = &dep->nodes[i];
    if (node->type == SHELL_NODE_CMD &&
        node->cmd.status_pipeline == SHELL_DEP_PIPE_STATUS_HEAD)
      i = flow_pipeline_mark_members(dep, (uint8_t)i, head_by_owner);
  }
}

/* A certified status point is the head of one complete retained run.
 * Walk only its own member sequence, skipping documents between owners. */
static SHELL_NONNULL(1, 2, 3) uint16_t
    flow_next_launch_cohort(const shell_dep_graph_t *dep,
                            const shell_flow_graph_t *graph, uint16_t *cursor) {
  while (*cursor < graph->point_count) {
    uint16_t at = (*cursor)++;
    const shell_flow_point_t *point = &graph->points[at];
    if (point->kind == SHELL_FLOW_PIPELINE_STATUS &&
        dep->nodes[point->owner].cmd.status_pipeline_launch_cohort)
      return at;
  }
  return SHELL_FLOW_NO_POINT;
}

static SHELL_NONNULL(1, 2) uint8_t
    flow_next_cohort_external(const shell_dep_graph_t *dep, uint8_t *cursor) {
  while (*cursor != SHELL_FLOW_NO_OWNER) {
    uint8_t owner = (*cursor)++;
    const shell_dep_node_t *node = &dep->nodes[owner];
    if (node->type != SHELL_NODE_CMD)
      continue;
    if (shell_dep_pipeline_tail(node->cmd.status_pipeline))
      *cursor = SHELL_FLOW_NO_OWNER;
    if (shell_dep_pipeline_cohort_external(&node->cmd))
      return owner;
  }
  return SHELL_FLOW_NO_OWNER;
}

/* A launch-only cohort supplies a parent snapshot to each admitted simple
 * external member. It does not certify their invocation or intra-pipeline
 * ordering. A separately certified ordinary numbered descriptor setup
 * is scalar-transparent; opaque and persistent parent setup remain excluded. */
static SHELL_NONNULL(1) bool flow_scalar_cohort_snapshot_admitted(
    const shell_dep_cmd_t *cmd) {
  return shell_dep_pipeline_cohort_external(cmd) && !cmd->group_depth &&
         !cmd->backgrounded &&
         (!cmd->has_redirections || (cmd->status_file_redirections &&
                                     !cmd->status_persistent_parent_setup)) &&
         cmd->effective_command_known && !cmd->effective_command_token &&
         cmd->effective_command_wrapper == SHELL_DEP_COMMAND_DIRECT;
}

/* A complete cohort of admitted external root stages with only transparent
 * setup has no parent-shell scalar mutation. This reuses the already validated
 * read-only argv/launch certificates; it never infers an external effect.
 * Mixed builtin, local setup, and incomplete cohorts keep the barrier. */
static SHELL_NONNULL(1, 2) bool flow_pipeline_preserves_parent_scalars(
    const shell_dep_graph_t *dep, const shell_flow_point_t *point) {
  if (point->kind != SHELL_FLOW_PIPELINE_STATUS ||
      !dep->nodes[point->owner].cmd.status_pipeline_launch_cohort)
    return false;
  for (uint8_t owner = point->owner; owner < dep->node_count; ++owner) {
    const shell_dep_node_t *node = &dep->nodes[owner];
    if (node->type != SHELL_NODE_CMD)
      continue;
    if (!flow_scalar_cohort_snapshot_admitted(&node->cmd))
      return false;
    if (shell_dep_pipeline_tail(node->cmd.status_pipeline))
      return true;
  }
  return false;
}

void shell_flow_pipeline_launch_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_point_set_t *reached,
    shell_flow_pipeline_launch_index_t *out) {
  *out = (shell_flow_pipeline_launch_index_t){0};
  uint16_t cursor = 0;
  for (uint16_t at; (at = flow_next_launch_cohort(dep, graph, &cursor)) !=
                    SHELL_FLOW_NO_POINT;) {
    uint8_t member = graph->points[at].owner;
    bool possible = shell_flow_point_contains(reached, at);
    for (uint8_t owner; (owner = flow_next_cohort_external(dep, &member)) !=
                        SHELL_FLOW_NO_OWNER;) {
      shell_flow_owner_insert(&out->anchored, owner);
      if (possible)
        shell_flow_owner_insert(&out->possible, owner);
    }
  }
}

void shell_flow_pipeline_status_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_point_set_t *reached,
    shell_flow_pipeline_status_index_t *out) {
  memset(out->head, SHELL_FLOW_NO_OWNER, sizeof out->head);
  memset(out->normal_return, 0, sizeof out->normal_return);
  uint8_t status;
  uint16_t cursor = 0, first;
  for (uint8_t head;
       (head = flow_pipeline_next_completion(graph, reached, &cursor, &status,
                                             &first)) != SHELL_FLOW_NO_OWNER;) {
    out->normal_return[head] = status;
    out->first_completion[head] = first;
    flow_pipeline_mark_members(dep, head, out->head);
  }
}

void shell_flow_pipeline_file_metadata_index_build(
    const shell_dep_graph_t *dep,
    const shell_flow_pipeline_status_index_t *index, uint16_t *edges_by_owner,
    const shell_flow_file_comparison_operands_t *operands) {
  memset(edges_by_owner, 0xff, dep->node_count * sizeof edges_by_owner[0]);
  for (uint16_t e = 0; e < dep->edge_count; ++e) {
    const shell_dep_edge_t *edge = &dep->edges[e];
    unsigned kind = flow_file_metadata_edge_kind(edge->type);
    if (!kind)
      continue;
    uint8_t head = index->head[edge->from];
    if (head == SHELL_FLOW_NO_OWNER || !index->normal_return[head])
      continue;
    const shell_dep_cmd_t *cmd = &dep->nodes[edge->from].cmd;
    if (cmd->kind != SHELL_COMMAND_CONDITIONAL ||
        !shell_dep_pipeline_tail(cmd->status_pipeline) ||
        kind != flow_file_metadata_kind(cmd, true))
      continue;
    if (flow_literal_metadata_edge(dep, edge, operands, true))
      edges_by_owner[edge->from] = e;
  }
}

static SHELL_NONNULL(1, 2) bool pipeline_has_passive_metadata_tail(
    const shell_dep_cmd_t *cmd, const shell_flow_pipeline_status_index_t *index,
    uint8_t owner) {
  uint8_t head = index->head[owner];
  return head != SHELL_FLOW_NO_OWNER && index->normal_return[head] &&
         cmd->kind == SHELL_COMMAND_CONDITIONAL &&
         shell_dep_pipeline_tail(cmd->status_pipeline);
}

uint8_t shell_flow_pipeline_file_metadata_group_body_results(
    const shell_dep_graph_t *dep,
    const shell_flow_pipeline_status_index_t *index, uint8_t owner,
    uint8_t wanted) {
  const shell_dep_cmd_t *cmd = &dep->nodes[owner].cmd;
  if (!pipeline_has_passive_metadata_tail(cmd, index, owner) ||
      !(flow_file_metadata_group_truth(cmd) & wanted))
    return 0;
  return flow_file_metadata_group_lane(cmd);
}

uint8_t shell_flow_pipeline_file_observation_body_results(
    const shell_dep_graph_t *dep,
    const shell_flow_pipeline_status_index_t *index,
    const shell_dep_edge_t *observation, uint8_t wanted) {
  uint8_t owner = (uint8_t)observation->from;
  uint32_t lanes = observation->flags & SHELL_DEP_EDGE_FLAG_METADATA_LANES;
  if (!lanes)
    return shell_flow_pipeline_file_metadata_group_body_results(dep, index,
                                                                owner, wanted);
  if (!pipeline_has_passive_metadata_tail(&dep->nodes[owner].cmd, index, owner))
    return 0;
  return (flow_metadata_lane_truth(lanes, SHELL_STATUS_SUCCESS) & wanted
              ? SHELL_STATUS_SUCCESS
              : 0u) |
         (flow_metadata_lane_truth(lanes, SHELL_STATUS_FAILURE) & wanted
              ? SHELL_STATUS_FAILURE
              : 0u);
}

void shell_flow_metadata_group_index_build(
    const shell_dep_graph_t *dep,
    const shell_flow_file_predicate_index_t *direct,
    const shell_flow_pipeline_status_index_t *pipeline,
    const shell_flow_file_comparison_operands_t *operands,
    shell_flow_metadata_group_index_t *out) {
  out->unary_count = out->comparison_count = 0;
  shell_flow_owner_set_t owners = {0};
  bool any = false;
  for (uint8_t owner = 0; owner < dep->node_count; ++owner) {
    const shell_dep_node_t *node = &dep->nodes[owner];
    if ((direct->point[owner] != SHELL_FLOW_NO_POINT &&
         direct->edge[owner] == UINT16_MAX) ||
        (node->type == SHELL_NODE_CMD &&
         pipeline_has_passive_metadata_tail(&node->cmd, pipeline, owner) &&
         (flow_file_metadata_group_truth(&node->cmd) ||
          node->cmd.conditional_status_covered))) {
      shell_flow_owner_insert(&owners, owner);
      any = true;
    }
  }
  if (!any)
    return;
  for (uint16_t i = 0; i < dep->edge_count; ++i) {
    const shell_dep_edge_t *edge = &dep->edges[i];
    unsigned kind = flow_file_metadata_edge_kind(edge->type);
    if (!kind || !shell_flow_owner_contains(&owners, (uint8_t)edge->from) ||
        !flow_literal_metadata_edge(dep, edge, operands, true))
      continue;
    const shell_dep_cmd_t *cmd = &dep->nodes[edge->from].cmd;
    if (!flow_file_metadata_group_truth(cmd) &&
        !(edge->flags & SHELL_DEP_EDGE_FLAG_METADATA_LANES))
      continue;
    if (kind == SHELL_DEP_TEST_FILE_UNARY)
      out->edge[out->unary_count++] = i;
    else
      out->edge[SHELL_DEP_MAX_EDGES - 1u - out->comparison_count++] = i;
  }
}

void shell_flow_pipeline_passive_body_status_build(
    const shell_dep_graph_t *dep,
    const shell_flow_pipeline_status_index_t *index, uint8_t body_status,
    shell_flow_pipeline_phase_status_t *out) {
  memset(out->normal_return, 0, sizeof out->normal_return);
  for (uint8_t owner = 0; owner < dep->node_count; ++owner) {
    uint8_t head = index->head[owner];
    if (head != SHELL_FLOW_NO_OWNER)
      out->normal_return[owner] = flow_pipeline_passive_body_status(
          &dep->nodes[owner].cmd, index->normal_return[head], body_status);
  }
}

static SHELL_NONNULL(1, 3) void flow_pipeline_member_bodies(
    const shell_dep_cmd_t *cmd, uint8_t normal,
    shell_flow_pipeline_member_status_t *member) {
  member->raw_success =
      flow_pipeline_passive_body_status(cmd, normal, SHELL_STATUS_SUCCESS);
  member->raw_failure =
      flow_pipeline_passive_body_status(cmd, normal, SHELL_STATUS_FAILURE);
}

void shell_flow_pipeline_member_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_pipeline_status_index_t *status,
    shell_flow_pipeline_member_index_t *out) {
  memset(out->member, 0, sizeof out->member);
  for (uint16_t j = 0; j < commands->success_count; ++j) {
    const shell_flow_point_t *point = &graph->points[commands->success[j]];
    out->member[point->owner].raw_success = flow_pipeline_phase_result(
        dep, graph, point, SHELL_FLOW_PIPELINE_PHASE_RAW_SUCCESS,
        PIPE_MEMBER_INVOKED);
  }
  for (uint16_t j = 0; j < commands->failure_count; ++j) {
    const shell_flow_point_t *point = &graph->points[commands->failure[j]];
    out->member[point->owner].raw_failure = flow_pipeline_phase_result(
        dep, graph, point, SHELL_FLOW_PIPELINE_PHASE_RAW_FAILURE,
        PIPE_MEMBER_INVOKED);
  }
  for (uint16_t j = 0; j < commands->setup_count; ++j) {
    const shell_flow_point_t *point = &graph->points[commands->setup[j]];
    uint8_t owner = point->owner;
    if (status->head[owner] == SHELL_FLOW_NO_OWNER)
      continue;
    const shell_dep_cmd_t *cmd = &dep->nodes[owner].cmd;
    shell_flow_pipeline_member_status_t *member = &out->member[owner];
    member->setup_failure = flow_pipeline_phase_result(
        dep, graph, point, SHELL_FLOW_PIPELINE_PHASE_SETUP_FAILURE,
        PIPE_MEMBER_ANY);
    if (!shell_dep_pipeline_invocation(cmd)) {
      uint8_t setup_success = flow_pipeline_phase_result(
          dep, graph, point, SHELL_FLOW_PIPELINE_PHASE_SETUP_SUCCESS,
          PIPE_MEMBER_PASSIVE);
      if (cmd->status_redirect_only)
        member->redirect_success = setup_success;
      else
        flow_pipeline_member_bodies(cmd, setup_success, member);
    }
  }
  for (uint8_t owner = 0; owner < dep->node_count; ++owner) {
    uint8_t head = status->head[owner];
    if (head == SHELL_FLOW_NO_OWNER)
      continue;
    const shell_dep_cmd_t *cmd = &dep->nodes[owner].cmd;
    if (!cmd->status_file_redirections && !shell_dep_pipeline_invocation(cmd))
      flow_pipeline_member_bodies(cmd, status->normal_return[head],
                                  &out->member[owner]);
  }
}

static inline SHELL_NONNULL(1, 3) bool flow_pipeline_add_continuation(
    const shell_flow_point_t *point, uint8_t return_mask,
    shell_flow_point_set_t *out) {
  bool any = false;
  for (uint8_t edge = 0; edge < point->successor_count; ++edge) {
    if (shell_flow_returning_edge_status(point, edge) & return_mask) {
      shell_flow_point_insert(out, point->successor[edge]);
      any = true;
    }
  }
  return any;
}

static inline SHELL_NONNULL(1, 4) bool flow_pipeline_add_completion_cuts(
    const shell_flow_point_t *point, uint16_t at, uint8_t return_mask,
    shell_flow_edge_cuts_t *cuts) {
  bool any = false;
  for (uint8_t edge = 0; edge < point->successor_count; ++edge) {
    uint8_t status = shell_flow_returning_edge_status(point, edge);
    if (!(status & (uint8_t)~return_mask)) {
      shell_flow_point_insert(&cuts->edge[edge], at);
      any = true;
    }
  }
  return any;
}

bool shell_flow_pipeline_phase_continuation_roots(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_owner_set_t *owners, shell_flow_pipeline_phase_t phase,
    uint8_t return_mask, shell_flow_point_set_t *out) {
  bool any = false;
  pipeline_phase_points_t span = flow_pipeline_phase_points(commands, phase);
  for (uint16_t j = 0; j < span.count; ++j) {
    const shell_flow_point_t *point = &graph->points[span.points[j]];
    if (!shell_flow_owner_contains(owners, point->owner))
      continue;
    pipeline_completion_ports_t ports =
        flow_pipeline_phase_ports(dep, graph, point, phase, PIPE_MEMBER_ANY);
    for (uint8_t k = 0; k < ports.count; ++k)
      any |= flow_pipeline_add_continuation(&graph->points[ports.at[k]],
                                            return_mask, out);
  }
  return any;
}

/* For a phase prerequisite, checking the result on a completion edge
 * is insufficient if another phase also enters the same port. Compare
 * its existing incoming adjacency to the at-most-two certified origins:
 * no whole-graph reverse walk or new provenance table is needed. */
static SHELL_NONNULL(1, 2) bool flow_pipeline_port_exclusive(
    const shell_flow_reverse_t *reverse,
    const pipeline_completion_ports_t *ports, uint16_t at) {
  shell_flow_adjacency_t incoming = shell_flow_incoming(reverse, at);
  for (uint16_t j = 0; j < incoming.count; ++j) {
    uint16_t from = incoming.points[j];
    bool known = false;
    for (uint8_t k = 0; k < ports->count; ++k)
      known |= ports->at[k] == at && ports->from[k] == from;
    if (!known)
      return false;
  }
  return true;
}

bool shell_flow_pipeline_phase_continuation_cuts(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_reverse_t *reverse, const shell_flow_owner_set_t *owners,
    shell_flow_pipeline_phase_t phase, uint8_t return_mask,
    shell_flow_edge_cuts_t *out) {
  bool any = false;
  pipeline_phase_points_t span = flow_pipeline_phase_points(commands, phase);
  for (uint16_t j = 0; j < span.count; ++j) {
    const shell_flow_point_t *point = &graph->points[span.points[j]];
    if (!shell_flow_owner_contains(owners, point->owner))
      continue;
    pipeline_completion_ports_t ports =
        flow_pipeline_phase_ports(dep, graph, point, phase, PIPE_MEMBER_ANY);
    for (uint8_t k = 0; k < ports.count; ++k) {
      uint16_t at = ports.at[k];
      if ((k && at == ports.at[0]) ||
          !flow_pipeline_port_exclusive(reverse, &ports, at))
        continue;
      any |= flow_pipeline_add_completion_cuts(&graph->points[at], at,
                                               return_mask, out);
    }
  }
  return any;
}

/* Roots use intersection: they select possible continuations. Cuts use
 * inclusion: their edge must prove the selected result. */
static SHELL_NONNULL(1, 2, 3, 4) bool flow_pipeline_select_continuations(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *reached,
    const shell_flow_pipeline_status_index_t *index,
    const shell_flow_owner_set_t *heads, uint8_t return_mask,
    shell_flow_point_set_t *roots, shell_flow_edge_cuts_t *cuts) {
  bool any = false;
  for (uint8_t head = shell_flow_owner_next(heads, 0);
       head != SHELL_FLOW_NO_OWNER;
       head = shell_flow_owner_next(heads, head + 1u)) {
    if (!(index->normal_return[head] & return_mask))
      continue;
    for (uint16_t at = index->first_completion[head]; at < graph->point_count;
         ++at) {
      const shell_flow_point_t *point = &graph->points[at];
      if (point->kind != SHELL_FLOW_PIPELINE_STATUS || point->owner != head)
        break;
      if (!shell_flow_point_contains(reached, at))
        continue;
      if (roots)
        any |= flow_pipeline_add_continuation(point, return_mask, roots);
      else
        any |= flow_pipeline_add_completion_cuts(point, at, return_mask, cuts);
    }
  }
  return any;
}

bool shell_flow_pipeline_continuation_roots(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *reached,
    const shell_flow_pipeline_status_index_t *index,
    const shell_flow_owner_set_t *heads, uint8_t return_mask,
    shell_flow_point_set_t *out) {
  return flow_pipeline_select_continuations(graph, reached, index, heads,
                                            return_mask, out, NULL);
}

bool shell_flow_pipeline_continuation_cuts(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *reached,
    const shell_flow_pipeline_status_index_t *index,
    const shell_flow_owner_set_t *heads, uint8_t return_mask,
    shell_flow_edge_cuts_t *out) {
  return flow_pipeline_select_continuations(graph, reached, index, heads,
                                            return_mask, NULL, out);
}

static SHELL_NONNULL(1, 2, 3, 4, 5) bool flow_pipeline_select_passive_body(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_point_set_t *reached,
    const shell_flow_pipeline_status_index_t *index,
    const shell_flow_owner_set_t *owners, uint8_t body_status, bool tail_only,
    shell_flow_point_set_t *roots, shell_flow_edge_cuts_t *cuts) {
  bool any = false;
  for (uint8_t owner = shell_flow_owner_next(owners, 0);
       owner != SHELL_FLOW_NO_OWNER;
       owner = shell_flow_owner_next(owners, owner + 1u)) {
    uint8_t head = index->head[owner];
    if (head == SHELL_FLOW_NO_OWNER)
      continue;
    const shell_dep_cmd_t *cmd = &dep->nodes[owner].cmd;
    bool tail = shell_dep_pipeline_tail(cmd->status_pipeline);
    uint8_t effective;
    if (tail) {
      effective = flow_pipeline_passive_body_status(
          cmd, index->normal_return[head], body_status);
    } else {
      /* The effective mask says nothing about an upstream body. Its
       * canonical intrinsic truth must establish the raw result. */
      if (tail_only || flow_pipeline_raw_body_returns(cmd) != body_status)
        continue;
      effective = index->normal_return[head];
    }
    if (!effective)
      continue;
    for (uint16_t at = index->first_completion[head]; at < graph->point_count;
         ++at) {
      const shell_flow_point_t *point = &graph->points[at];
      if (point->kind != SHELL_FLOW_PIPELINE_STATUS || point->owner != head)
        break;
      if (shell_flow_point_contains(reached, at)) {
        if (roots)
          any |= flow_pipeline_add_continuation(point, effective, roots);
        else
          any |= flow_pipeline_add_completion_cuts(point, at, effective, cuts);
      }
      /* A passive member's own fallible setup has exactly one body port:
       * the first one. The second completes without evaluating its body.
       * Setup on a sibling does not suppress this member's local result. */
      if (cmd->status_file_redirections)
        break;
    }
  }
  return any;
}

bool shell_flow_pipeline_passive_tail_cuts(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_point_set_t *reached,
    const shell_flow_pipeline_status_index_t *index,
    const shell_flow_owner_set_t *owners, uint8_t body_status,
    shell_flow_edge_cuts_t *out) {
  return flow_pipeline_select_passive_body(dep, graph, reached, index, owners,
                                           body_status, true, NULL, out);
}

bool shell_flow_pipeline_passive_body_cuts(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_point_set_t *reached,
    const shell_flow_pipeline_status_index_t *index,
    const shell_flow_owner_set_t *owners, uint8_t body_status,
    shell_flow_edge_cuts_t *out) {
  return flow_pipeline_select_passive_body(dep, graph, reached, index, owners,
                                           body_status, false, NULL, out);
}

bool shell_flow_pipeline_passive_tail_roots(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_point_set_t *reached,
    const shell_flow_pipeline_status_index_t *index,
    const shell_flow_owner_set_t *owners, uint8_t body_status,
    shell_flow_point_set_t *out) {
  return flow_pipeline_select_passive_body(dep, graph, reached, index, owners,
                                           body_status, true, out, NULL);
}

static inline SHELL_NONNULL(1, 2, 5) uint16_t flow_forward_filtered_search(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *roots,
    const shell_flow_point_set_t *cuts, const shell_flow_edge_cuts_t *edge_cuts,
    shell_flow_point_set_t *out, const shell_flow_point_set_t *targets,
    uint32_t *remaining) {
  uint16_t pending[SHELL_FLOW_MAX_POINTS], count = 0;
  unsigned bytes = (graph->point_count + 7u) / 8u;
  unsigned tail = graph->point_count % 8u;
  unsigned complete = graph->point_count / 8u, byte = 0;
  /* The complemented cut set never contributes a seed on its own.
   * Keep the original increasing enqueue order: the DFS consumes it
   * as a stack and boolean callers can stop at the first witness. */
  for (; byte + sizeof(uint64_t) <= complete; byte += sizeof(uint64_t)) {
    uint64_t seed = flow_bitmap_word(roots, byte);
    if (cuts)
      seed &= ~flow_bitmap_word(cuts, byte);
    /* Boolean parent queries can hit a root without a second sweep
     * over the bitmaps or popping any unrelated point. */
    if (targets && seed) {
      uint64_t hit = seed & flow_bitmap_word(targets, byte);
      if (hit)
        return flow_first_word_point(hit, byte);
    }
    memcpy(out->bits + byte, &seed, sizeof(seed));
    if (!seed)
      continue;
    ORIGIN_WORK(SHELLSPLIT_TEST_WORK_FLOW_SEED_WORD);
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    while (seed) {
      pending[count++] = (uint16_t)(8u * byte + shell_ctz64(seed));
      seed &= seed - 1u;
    }
#else
    for (unsigned offset = 0; offset < sizeof(seed); ++offset) {
      unsigned bits = out->bits[byte + offset];
      while (bits) {
        pending[count++] = (uint16_t)(8u * (byte + offset) + shell_ctz32(bits));
        bits &= bits - 1u;
      }
    }
#endif
  }
  for (; byte < bytes; ++byte) {
    unsigned seed = flow_live_bits(roots, byte, bytes, tail);
    if (cuts)
      seed &= (unsigned)~cuts->bits[byte];
    unsigned hit = targets ? seed & targets->bits[byte] : 0u;
    if (hit)
      return (uint16_t)(byte * 8u + shell_ctz32(hit));
    /* Seed seen in bulk, then enqueue only surviving roots. */
    out->bits[byte] = (uint8_t)seed;
    while (seed) {
      pending[count++] = (uint16_t)(8u * byte + shell_ctz32(seed));
      seed &= seed - 1u;
    }
  }
  return flow_forward_search(graph, cuts, out->bits, pending, count, targets,
                             edge_cuts, remaining);
}

void shell_flow_forward_cut_index(const shell_flow_graph_t *graph,
                                  const shell_flow_point_set_t *roots,
                                  const shell_flow_point_set_t *cuts,
                                  shell_flow_point_set_t *out) {
  (void)flow_forward_filtered_search(graph, roots, cuts, NULL, out, NULL, NULL);
}

/* The forward hit establishes at least one selected launch whose
 * successor reaches target. Matching its outgoing edge against the single
 * backward closure recovers the first owner without per-point provenance
 * in ordinary boolean queries or a pairwise reachability matrix. */
static SHELL_NONNULL(1, 2, 4) bool flow_parent_pair_witness(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *starts,
    uint16_t target, uint8_t witness[2]) {
  shell_flow_reverse_t reverse;
  shell_flow_point_set_t can_reach;
  shell_flow_reverse_build(graph, &reverse);
  shell_flow_reverse_index(graph, &reverse, &target, 1, &can_reach);
  /* Reverse closure includes the arrival itself. Retain that point as a
   * source only if a real outgoing edge returns to it. Every other point
   * in the intersection has a positive-length path by construction. */
  if (shell_flow_point_contains(starts, target)) {
    const shell_flow_point_t *point = &graph->points[target];
    bool cycle = false;
    for (uint8_t edge = 0; edge < point->successor_count; ++edge)
      cycle |= shell_flow_point_contains(&can_reach, point->successor[edge]);
    if (!cycle)
      can_reach.bits[target / 8u] &= (uint8_t)~(1u << (target % 8u));
  }
  uint16_t source = shell_flow_first_intersection(graph, starts, &can_reach);
  if (source == SHELL_FLOW_NO_POINT)
    return false;
  witness[0] = graph->points[source].owner;
  witness[1] = graph->points[target].owner;
  return true;
}

/* Keep the stable lowest target for materialized witnesses. Boolean
 * callers need only existence, so an immediate successor hit or the first
 * target reached can finish without expanding unrelated tails. */
static SHELL_NONNULL(1, 2, 3) uint16_t
    flow_parent_pair_target(const shell_flow_graph_t *graph,
                            const shell_flow_point_set_t *roots,
                            const shell_flow_point_set_t *targets,
                            bool collect_witness, uint32_t *remaining) {
  shell_flow_point_set_t reached;
  if (!collect_witness)
    return flow_forward_filtered_search(graph, roots, NULL, NULL, &reached,
                                        targets, remaining);
  uint16_t immediate;
  if (shell_flow_cut_root_witness(graph, roots, NULL, targets, &immediate))
    return immediate;
  (void)flow_forward_filtered_search(graph, roots, NULL, NULL, &reached, NULL,
                                     NULL);
  return shell_flow_first_intersection(graph, targets, &reached);
}

typedef struct {
  shell_flow_point_set_t writes, reads, writer_targets, after_write, after_read;
  bool any_write, any_read;
} flow_parent_pair_seeds_t;

/* Seed successors, not the launches themselves, so one visit cannot make
 * a same-owner conflict. If both roles include this source, writer->writer
 * already covers it for the access query. The exact cross-role query seeds
 * both. */
static inline SHELL_NONNULL(1, 2) void flow_parent_pair_seed(
    flow_parent_pair_seeds_t *seed, const shell_flow_point_t *point,
    uint16_t at, bool write, bool read, bool include_writer_pairs) {
  if (read || include_writer_pairs)
    shell_flow_point_insert(&seed->writer_targets, at);
  bool read_start = read && (!write || !include_writer_pairs);
  if (read_start)
    shell_flow_point_insert(&seed->reads, at);
  seed->any_read |= read_start;
  seed->any_write |= write;
  if (write)
    shell_flow_point_insert(&seed->writes, at);
  for (uint8_t edge = 0; edge < point->successor_count; ++edge) {
    if (write)
      shell_flow_point_insert(&seed->after_write, point->successor[edge]);
    if (read_start)
      shell_flow_point_insert(&seed->after_read, point->successor[edge]);
  }
}

static inline bool parent_route_spend(uint32_t *remaining) {
  if (!remaining)
    return true;
  if (!*remaining)
    return false;
  --*remaining;
  return true;
}

/* A NULL writer set selects every launch; NULL readers disable that role.
 * An indexed caller supplies both explicit role sets. */
static SHELL_NONNULL(1, 2) shell_flow_pair_search_t flow_parent_may_pair(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *reached,
    const shell_flow_owner_set_t *writers,
    const shell_flow_owner_set_t *readers, bool include_writer_pairs,
    const uint16_t *launch_points, uint8_t *witness, uint32_t *remaining) {
  flow_parent_pair_seeds_t seed = {0};
  if (launch_points) {
    shell_flow_owner_set_t selected = *writers;
    for (unsigned pass = 0; pass < 2u; ++pass) {
      for (uint8_t owner = shell_flow_owner_next(&selected, 0);
           owner != SHELL_FLOW_NO_OWNER;
           owner = shell_flow_owner_next(&selected, (uint8_t)(owner + 1u))) {
        if (!parent_route_spend(remaining))
          return SHELL_FLOW_PAIR_BUDGET_EXHAUSTED;
        uint16_t at = launch_points[owner];
        if (at != SHELL_FLOW_NO_POINT && shell_flow_point_contains(reached, at))
          flow_parent_pair_seed(&seed, &graph->points[at], at, pass == 0u,
                                pass ||
                                    shell_flow_owner_contains(readers, owner),
                                include_writer_pairs);
      }
      if (pass)
        break;
      /* Readers alone cannot conflict. An adjacent writer pair is a complete
       * boolean answer, so neither conclusion needs reader-only seeds. */
      if (!seed.any_write)
        return SHELL_FLOW_PAIR_ABSENT;
      if (!witness && shell_flow_first_intersection(graph, &seed.after_write,
                                                    &seed.writer_targets) !=
                          SHELL_FLOW_NO_POINT)
        return SHELL_FLOW_PAIR_FOUND;
      for (unsigned i = 0; i < sizeof selected.bits; ++i)
        selected.bits[i] = readers->bits[i] & (uint8_t)~writers->bits[i];
    }
  } else {
    for (uint16_t at = 0; at < graph->point_count; ++at) {
      const shell_flow_point_t *point = &graph->points[at];
      if (point->kind != SHELL_FLOW_ASYNC_LAUNCH ||
          !shell_flow_point_contains(reached, at))
        continue;
      bool write = !writers || shell_flow_owner_contains(writers, point->owner);
      bool read = readers && shell_flow_owner_contains(readers, point->owner);
      if (write || read)
        flow_parent_pair_seed(&seed, point, at, write, read,
                              include_writer_pairs);
    }
  }
  if (!seed.any_write)
    return SHELL_FLOW_PAIR_ABSENT;
  uint16_t target =
      flow_parent_pair_target(graph, &seed.after_write, &seed.writer_targets,
                              witness != NULL, remaining);
  if (target == FLOW_SEARCH_BUDGET_EXHAUSTED)
    return SHELL_FLOW_PAIR_BUDGET_EXHAUSTED;
  bool from_writer = target != SHELL_FLOW_NO_POINT;
  if (!from_writer && seed.any_read)
    target = flow_parent_pair_target(graph, &seed.after_read, &seed.writes,
                                     witness != NULL, remaining);
  if (target == FLOW_SEARCH_BUDGET_EXHAUSTED)
    return SHELL_FLOW_PAIR_BUDGET_EXHAUSTED;
  if (target == SHELL_FLOW_NO_POINT)
    return SHELL_FLOW_PAIR_ABSENT;
  return !witness || flow_parent_pair_witness(
                         graph, from_writer ? &seed.writes : &seed.reads,
                         target, witness)
             ? SHELL_FLOW_PAIR_FOUND
             : SHELL_FLOW_PAIR_ABSENT;
}

bool shell_flow_parent_may_launch_pair(const shell_flow_graph_t *graph,
                                       const shell_flow_point_set_t *reached) {
  return flow_parent_may_pair(graph, reached, NULL, NULL, true, NULL, NULL,
                              NULL) == SHELL_FLOW_PAIR_FOUND;
}

bool shell_flow_parent_may_share_access_route(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *reached,
    const shell_flow_owner_set_t *writers,
    const shell_flow_owner_set_t *readers) {
  return flow_parent_may_pair(graph, reached, writers, readers, true, NULL,
                              NULL, NULL) == SHELL_FLOW_PAIR_FOUND;
}

bool shell_flow_parent_may_share_access_route_indexed(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *reached,
    const shell_flow_owner_set_t *writers,
    const shell_flow_owner_set_t *readers, const uint16_t *launch_points) {
  return flow_parent_may_pair(graph, reached, writers, readers, true,
                              launch_points, NULL,
                              NULL) == SHELL_FLOW_PAIR_FOUND;
}

shell_flow_pair_search_t shell_flow_parent_access_screen_metered(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *reached,
    const shell_flow_owner_set_t *writers,
    const shell_flow_owner_set_t *readers, const uint16_t *launch_points,
    uint32_t *remaining) {
  return flow_parent_may_pair(graph, reached, writers, readers, true,
                              launch_points, NULL, remaining);
}

/* Two real sources suffice: a target can exclude only its own owner.
 * An omitted third source cannot change whether a distinct witness exists,
 * and successors receive both retained sources. When the source and
 * target roles are disjoint, the first source works for every target, so
 * no merge needs a second arrival. No reachability matrix. */
typedef struct {
  uint16_t pending[SHELL_FLOW_MAX_POINTS], count;
  uint8_t origins[SHELL_FLOW_MAX_POINTS][2];
  shell_flow_point_set_t seeded, first_sent;
  bool keep_second;
} parent_distinct_walk_t;

/* Each launch point is seeded once, before propagation begins. */
static SHELL_NONNULL(1) void parent_seed_origin(parent_distinct_walk_t *walk,
                                                uint16_t at, uint8_t origin) {
  shell_flow_point_insert(&walk->seeded, at);
  walk->origins[at][0] = origin;
  walk->origins[at][1] = SHELL_FLOW_NO_OWNER;
  walk->pending[walk->count++] = at;
}

static SHELL_NONNULL(1) void parent_enqueue_origin(parent_distinct_walk_t *walk,
                                                   uint16_t at,
                                                   uint8_t origin) {
  uint8_t *pair = walk->origins[at];
  if (!shell_flow_point_contains(&walk->seeded, at)) {
    parent_seed_origin(walk, at, origin);
    return;
  }
  if (pair[0] == origin || pair[1] != SHELL_FLOW_NO_OWNER || !walk->keep_second)
    return;
  pair[1] = origin;
  /* The first arrival enqueues the point. A second arrival joins its
   * pending work unless the first was already sent. No third arrival
   * can enqueue this point. */
  if (shell_flow_point_contains(&walk->first_sent, at))
    walk->pending[walk->count++] = at;
}

static SHELL_NONNULL(1, 2, 3, 4, 9) shell_flow_pair_search_t
    parent_distinct_in_order(const shell_flow_graph_t *graph,
                             const shell_flow_point_set_t *reached,
                             const shell_flow_owner_set_t *starts,
                             const shell_flow_owner_set_t *targets,
                             const uint16_t *launch_points,
                             const shell_flow_edge_cuts_t *cuts,
                             bool overlapping_roles, uint32_t *remaining,
                             uint8_t witness[2]) {
  parent_distinct_walk_t walk;
  walk.count = 0;
  walk.keep_second = overlapping_roles;
  memset(walk.seeded.bits, 0, (graph->point_count + 7u) / 8u);
  memset(walk.first_sent.bits, 0, (graph->point_count + 7u) / 8u);
  if (launch_points) {
    for (uint8_t owner = shell_flow_owner_next(starts, 0);
         owner != SHELL_FLOW_NO_OWNER;
         owner = shell_flow_owner_next(starts, (uint8_t)(owner + 1u))) {
      if (!parent_route_spend(remaining))
        return SHELL_FLOW_PAIR_BUDGET_EXHAUSTED;
      uint16_t at = launch_points[owner];
      if (at != SHELL_FLOW_NO_POINT && shell_flow_point_contains(reached, at))
        parent_seed_origin(&walk, at, owner);
    }
  } else {
    for (uint16_t at = 0; at < graph->point_count; ++at) {
      const shell_flow_point_t *point = &graph->points[at];
      if (point->kind == SHELL_FLOW_ASYNC_LAUNCH &&
          shell_flow_point_contains(reached, at) &&
          shell_flow_owner_contains(starts, point->owner))
        parent_seed_origin(&walk, at, point->owner);
    }
  }
  while (walk.count) {
    if (!parent_route_spend(remaining))
      return SHELL_FLOW_PAIR_BUDGET_EXHAUSTED;
    uint16_t at = walk.pending[--walk.count];
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
    shellsplit_test_metadata_charge(SHELLSPLIT_TEST_WORK_PARENT_ORIGIN_STEP);
#endif
    unsigned first = shell_flow_point_contains(&walk.first_sent, at);
    shell_flow_point_insert(&walk.first_sent, at);
    const uint8_t *origins = walk.origins[at];
    unsigned end = 1u + (origins[1] != SHELL_FLOW_NO_OWNER);
    const shell_flow_point_t *point = &graph->points[at];
    if (point->kind == SHELL_FLOW_ASYNC_LAUNCH &&
        shell_flow_owner_contains(targets, point->owner)) {
      for (unsigned j = first; j < end; ++j) {
        if (origins[j] == point->owner)
          continue;
        witness[0] = origins[j];
        witness[1] = point->owner;
        return SHELL_FLOW_PAIR_FOUND;
      }
    }
    for (unsigned edge = 0; edge < point->successor_count; ++edge) {
      if (cuts && shell_flow_point_contains(&cuts->edge[edge], at))
        continue;
      for (unsigned j = first; j < end; ++j)
        parent_enqueue_origin(&walk, point->successor[edge], origins[j]);
    }
  }
  return SHELL_FLOW_PAIR_ABSENT;
}

bool shell_flow_parent_distinct_route_witness(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *reached,
    const shell_flow_owner_set_t *first, const shell_flow_owner_set_t *second,
    uint8_t witness[2]) {
  return shell_flow_parent_distinct_route_witness_cut(graph, reached, first,
                                                      second, NULL, witness);
}

static SHELL_NONNULL(1, 2, 3, 4, 8) shell_flow_pair_search_t
    parent_distinct_route_search(const shell_flow_graph_t *graph,
                                 const shell_flow_point_set_t *reached,
                                 const shell_flow_owner_set_t *first,
                                 const shell_flow_owner_set_t *second,
                                 const uint16_t *launch_points,
                                 const shell_flow_edge_cuts_t *cuts,
                                 uint32_t *remaining, uint8_t witness[2]) {
  unsigned first_bits = 0, second_bits = 0, shared = 0, different = 0;
  for (size_t j = 0; j < sizeof first->bits; ++j) {
    unsigned a = first->bits[j], b = second->bits[j];
    first_bits |= a;
    second_bits |= b;
    shared |= a & b;
    different |= a ^ b;
  }
  if (!first_bits || !second_bits)
    return SHELL_FLOW_PAIR_ABSENT;
  shell_flow_pair_search_t result =
      parent_distinct_in_order(graph, reached, first, second, launch_points,
                               cuts, shared != 0u, remaining, witness);
  if (result != SHELL_FLOW_PAIR_ABSENT || !different)
    return result;
  return parent_distinct_in_order(graph, reached, second, first, launch_points,
                                  cuts, shared != 0u, remaining, witness);
}

bool shell_flow_parent_distinct_route_witness_cut(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *reached,
    const shell_flow_owner_set_t *first, const shell_flow_owner_set_t *second,
    const shell_flow_edge_cuts_t *cuts, uint8_t witness[2]) {
  return parent_distinct_route_search(graph, reached, first, second, NULL, cuts,
                                      NULL, witness) == SHELL_FLOW_PAIR_FOUND;
}

bool shell_flow_parent_distinct_route_witness_indexed(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *reached,
    const shell_flow_owner_set_t *first, const shell_flow_owner_set_t *second,
    const uint16_t *launch_points, const shell_flow_edge_cuts_t *cuts,
    uint8_t witness[2]) {
  return parent_distinct_route_search(graph, reached, first, second,
                                      launch_points, cuts, NULL,
                                      witness) == SHELL_FLOW_PAIR_FOUND;
}

shell_flow_pair_search_t shell_flow_parent_distinct_route_search_indexed(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *reached,
    const shell_flow_owner_set_t *first, const shell_flow_owner_set_t *second,
    const uint16_t *launch_points, const shell_flow_edge_cuts_t *cuts,
    uint32_t *remaining, uint8_t witness[2]) {
  return parent_distinct_route_search(graph, reached, first, second,
                                      launch_points, cuts, remaining, witness);
}

bool shell_flow_parent_access_witness(const shell_flow_graph_t *graph,
                                      const shell_flow_point_set_t *reached,
                                      const shell_flow_owner_set_t *writers,
                                      const shell_flow_owner_set_t *readers,
                                      uint8_t witness[2]) {
  return flow_parent_may_pair(graph, reached, writers, readers, true, NULL,
                              witness, NULL) == SHELL_FLOW_PAIR_FOUND;
}

bool shell_flow_parent_cross_role_witness(const shell_flow_graph_t *graph,
                                          const shell_flow_point_set_t *reached,
                                          const shell_flow_owner_set_t *first,
                                          const shell_flow_owner_set_t *second,
                                          uint8_t witness[2]) {
  return flow_parent_may_pair(graph, reached, first, second, false, NULL,
                              witness, NULL) == SHELL_FLOW_PAIR_FOUND;
}

void shell_flow_forward_edge_cut_index(const shell_flow_graph_t *graph,
                                       const shell_flow_point_set_t *roots,
                                       const shell_flow_edge_cuts_t *cuts,
                                       shell_flow_point_set_t *out) {
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
  shellsplit_test_metadata_charge(SHELLSPLIT_TEST_WORK_FLOW_EDGE_CUT_TRAVERSAL);
#endif
  (void)flow_forward_filtered_search(graph, roots, NULL, cuts, out, NULL, NULL);
}

void shell_flow_getopts_index_build(const shell_dep_graph_t *dep,
                                    const shell_flow_graph_t *flow,
                                    const shell_flow_point_set_t *reached,
                                    shell_flow_getopts_index_t *out) {
  shell_flow_point_set_t roots = {0}, resets = {0}, batches = {0}, stale;
  shell_flow_owner_set_t blocked = {0};
  uint8_t forms[SHELL_DEP_MAX_NODES] = {0};
  memset(out, 0, sizeof(*out));
  shell_flow_point_insert(&roots, SHELL_FLOW_ENTRY_ID);
  for (uint16_t at = 0; at < flow->point_count; ++at) {
    if (!shell_flow_point_contains(reached, at))
      continue;
    const shell_flow_point_t *point = &flow->points[at];
    switch ((shell_flow_point_kind_t)point->kind) {
    case SHELL_FLOW_RETURN_SUCCESS:
      if (point->owner < dep->node_count &&
          dep->nodes[point->owner].type == SHELL_NODE_CMD &&
          shell_dep_optind_unset_reset(&dep->nodes[point->owner].cmd))
        shell_flow_point_insert(&resets, at);
      continue;
    case SHELL_FLOW_OPTIND_RESET:
      shell_flow_point_insert(&resets, at);
      continue;
    case SHELL_FLOW_INVOKE:
      if (point->owner < dep->node_count &&
          dep->nodes[point->owner].type == SHELL_NODE_CMD) {
        const shell_dep_cmd_t *cmd = &dep->nodes[point->owner].cmd;
        /* A source may be emitted at more than one status port. Decode
         * its request once and combine all of those arrivals by owner. */
        const uint8_t owner = point->owner;
        if (!forms[owner])
          forms[owner] = (uint8_t)shell_dep_getopts_form(cmd) + 1u;
        shell_dep_getopts_form_t form = forms[owner] - 1u;
        if (form == SHELL_DEP_GETOPTS_EXPLICIT ||
            form == SHELL_DEP_GETOPTS_POSITIONAL)
          shell_flow_point_insert(&batches, at);
        if (form == SHELL_DEP_GETOPTS_REJECTED_BEFORE_SCAN)
          shell_flow_owner_insert(&out->rejected_before_scan, owner);
        unsigned first_positional;
        if (form == SHELL_DEP_GETOPTS_REJECTED_BEFORE_SCAN ||
            (form == SHELL_DEP_GETOPTS_NOT_PARENT &&
             (shell_dep_job_analysis_preserves_scalar(cmd, "OPTIND", 6u) ||
              shell_dep_literal_positional_set(cmd, &first_positional) ||
              shell_dep_literal_positional_shift(cmd, &first_positional))))
          continue;
      }
      break;
    case SHELL_FLOW_PREDICATE:
      if (point->owner < dep->node_count &&
          dep->nodes[point->owner].type == SHELL_NODE_CMD &&
          shell_dep_flow_passive_scalar_predicate(
              &dep->nodes[point->owner].cmd))
        continue;
      break;
    case SHELL_FLOW_FILE_SETUP:
      /* Redirection cannot advance the parser. Only the shared certificate
       * excludes expansion/process effects here, independently of status. */
      if (point->owner < dep->node_count &&
          dep->nodes[point->owner].type == SHELL_NODE_CMD &&
          shell_dep_literal_setup_preserves_scalars(
              &dep->nodes[point->owner].cmd))
        continue;
      break;
    case SHELL_FLOW_TEMP_OPTIND_SETUP:
    case SHELL_FLOW_PIPELINE_STATUS:
    case SHELL_FLOW_SCOPE_ENTRY:
    case SHELL_FLOW_SCOPE_RESTORE:
    case SHELL_FLOW_STATUS_CASE:
      break;
    default:
      continue;
    }
    for (uint8_t e = 0; e < point->successor_count; ++e)
      shell_flow_point_insert(&roots, point->successor[e]);
  }
  shell_flow_forward_cut_index(flow, &roots, &resets, &stale);
  /* A local successful setup qualifies only its own invocation. Neither
   * the failed setup edge nor any continuation inherits that proof. */
  for (uint16_t at = 0; at < flow->point_count; ++at) {
    const shell_flow_point_t *point = &flow->points[at];
    if (point->kind != SHELL_FLOW_TEMP_OPTIND_SETUP)
      continue;
    for (uint8_t e = 0; e < point->successor_count; ++e) {
      uint16_t to = point->successor[e];
      if (flow->points[to].kind == SHELL_FLOW_INVOKE &&
          flow->points[to].owner == point->owner)
        stale.bits[to / 8u] &= (uint8_t)~(1u << (to % 8u));
    }
  }
  for (uint16_t at = 0; at < flow->point_count; ++at) {
    if (!shell_flow_point_contains(&batches, at))
      continue;
    uint8_t owner = flow->points[at].owner;
    shell_flow_owner_insert(
        shell_flow_point_contains(&stale, at) ? &blocked : &out->fresh_batches,
        owner);
  }
  for (unsigned j = 0; j < sizeof(out->fresh_batches.bits); ++j)
    out->fresh_batches.bits[j] &= (uint8_t)~blocked.bits[j];
}

static SHELL_NONNULL(1, 4, 5) bool flow_positional_same(
    const shell_dep_graph_t *dep, shell_flow_positional_frame_t a,
    shell_flow_positional_frame_t b, uint32_t *remaining, bool *limited) {
  if (a.owner == b.owner &&
      (a.owner == SHELL_FLOW_NO_OWNER || a.skipped == b.skipped))
    return true;
  if (a.owner == SHELL_FLOW_NO_OWNER || b.owner == SHELL_FLOW_NO_OWNER)
    return false;
  const shell_dep_cmd_t *left = &dep->nodes[a.owner].cmd,
                        *right = &dep->nodes[b.owner].cmd;
  /* Both owners came from the same certified literal-set census. */
  unsigned first = left->effective_command_token + 2u + a.skipped;
  unsigned second = right->effective_command_token + 2u + b.skipped;
  if (left->token_count - first != right->token_count - second)
    return false;
  /* Compare the actual remaining field vector, never a hash or joined
   * string. Charge each bounded exact decode before visiting source. */
  for (; first < left->token_count; ++first, ++second) {
    uint64_t cost =
        (uint64_t)left->token_lens[first] + right->token_lens[second] + 1u;
    if (cost > *remaining) {
      *limited = true;
      return false;
    }
    *remaining -= (uint32_t)cost;
    char l[256], r[256];
    size_t ln, rn;
    if (!shell_word_write_static_argument(
            left->tokens[first], left->token_lens[first], l, sizeof l, &ln) ||
        !shell_word_write_static_argument(right->tokens[second],
                                          right->token_lens[second], r,
                                          sizeof r, &rn) ||
        ln != rn || memcmp(l, r, ln))
      return false;
  }
  return true;
}

/* A common count is useful even if no exact vector survives the merge.
 * Only literal-byte equality can keep the representative value owner. */
static SHELL_NONNULL(1, 2, 4, 5) void flow_positional_merge(
    const shell_dep_graph_t *dep, shell_flow_positional_frame_t *left,
    shell_flow_positional_frame_t right, uint32_t *remaining, bool *limited) {
  unsigned lo = shell_flow_positional_minimum(*left);
  unsigned hi = shell_flow_positional_maximum(*left);
  unsigned rlo = shell_flow_positional_minimum(right);
  unsigned rhi = shell_flow_positional_maximum(right);
  left->minimum = (uint8_t)(lo < rlo ? lo : rlo);
  left->maximum = (uint8_t)(hi > rhi ? hi : rhi);
  if (left->count != right.count)
    left->count = UINT8_MAX;
  if (left->identity != right.identity ||
      left->identity_skipped != right.identity_skipped) {
    left->identity = 0u;
    left->identity_skipped = 0u;
  }
  if (!flow_positional_same(dep, *left, right, remaining, limited)) {
    left->owner = SHELL_FLOW_NO_OWNER;
    left->skipped = 0u;
  }
}

static SHELL_NONNULL(1) bool flow_positional_mutator(
    const shell_dep_cmd_t *cmd) {
  unsigned head = cmd->effective_command_token;
  return cmd->effective_command_known && head < cmd->token_count &&
         (shell_source_word_static_equals(cmd->tokens[head],
                                          cmd->token_lens[head], "set") ||
          shell_source_word_static_equals(cmd->tokens[head],
                                          cmd->token_lens[head], "shift") ||
          shell_source_word_static_equals(cmd->tokens[head],
                                          cmd->token_lens[head], "source") ||
          shell_source_word_static_equals(cmd->tokens[head],
                                          cmd->token_lens[head], ".") ||
          shell_source_word_static_equals(cmd->tokens[head],
                                          cmd->token_lens[head], "eval"));
}

static bool flow_positional_invocation_preserves(const shell_dep_cmd_t *cmd,
                                                 bool shifting) {
  return cmd &&
         (shifting ||
          (!flow_positional_mutator(cmd) &&
           (shell_dep_getopts_form(cmd) != SHELL_DEP_GETOPTS_NOT_PARENT ||
            shell_dep_optind_unset_reset(cmd) ||
            shell_dep_job_analysis_preserves_scalar(cmd, "OPTIND", 6u))));
}

/* Refine only the actual raw observation's continuation. Setup failure
 * never proves a predicate. Count bounds are finite representation facts
 * plus an unbounded upper tail, not an assumed maximum entry argv. */
static shell_flow_positional_frame_t
flow_positional_guard_frame(const shell_dep_cmd_t *cmd,
                            const shell_flow_point_t *point, uint8_t edge,
                            shell_flow_positional_frame_t frame) {
  if (!cmd || frame.count != UINT8_MAX)
    return frame;
  uint8_t raw;
  if (point->kind == SHELL_FLOW_PREDICATE) {
    raw = shell_flow_predicate_edge_status(point, edge);
    if (cmd->pipeline_negated)
      raw = shell_status_invert(raw);
  } else if (point->kind == SHELL_FLOW_RETURN_SUCCESS)
    raw = SHELL_STATUS_SUCCESS;
  else if (point->kind == SHELL_FLOW_RETURN_FAILURE)
    raw = SHELL_STATUS_FAILURE;
  else
    return frame;
  if (raw != SHELL_STATUS_SUCCESS && raw != SHELL_STATUS_FAILURE)
    return frame;
  unsigned lo = shell_flow_positional_minimum(frame);
  unsigned hi = shell_flow_positional_maximum(frame);
  unsigned index;
  bool set_on_success;
  if (shell_dep_positional_presence_test(cmd, &index, &set_on_success)) {
    bool present = (raw == SHELL_STATUS_SUCCESS) == set_on_success;
    if (present) {
      if (hi != UINT8_MAX && index > hi)
        return frame;
      if (index > lo)
        lo = index > SHELL_DEP_MAX_TOKENS ? SHELL_DEP_MAX_TOKENS : index;
    } else {
      if (!index || index <= lo)
        return frame;
      if (index - 1u < hi && index <= SHELL_DEP_MAX_TOKENS)
        hi = index - 1u;
    }
  } else {
    shell_dep_scalar_length_test_t test;
    if (!shell_dep_positional_length_test(cmd, &test, &index) || index)
      return frame;
    unsigned least = UINT8_MAX, greatest = 0u;
    unsigned end = hi == UINT8_MAX ? SHELL_DEP_MAX_TOKENS : hi;
    for (unsigned count = lo; count <= end; ++count) {
      if (shell_dep_scalar_length_count_return(&test, count) != raw)
        continue;
      if (least == UINT8_MAX)
        least = count;
      greatest = count;
    }
    if (hi == UINT8_MAX && (shell_dep_scalar_length_range_return(
                                &test, SHELL_DEP_MAX_TOKENS + 1u, UINT64_MAX) &
                            raw)) {
      if (least == UINT8_MAX)
        least = SHELL_DEP_MAX_TOKENS;
      greatest = UINT8_MAX;
    }
    if (least == UINT8_MAX)
      return frame;
    lo = least;
    hi = greatest;
  }
  frame.minimum = (uint8_t)lo;
  frame.maximum = (uint8_t)hi;
  frame.count = lo == hi ? (uint8_t)lo : UINT8_MAX;
  return frame;
}

static const shell_dep_word_value_t *flow_split_frame_depth(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_positional_frame_t *frames, uint8_t owner,
    shell_flow_positional_frame_t frame, shell_reached_vector_cache_t *cache,
    uint32_t *remaining, bool *limited,
    shell_reached_positional_named_lookup_fn lookup, void *context,
    unsigned depth);

static const shell_dep_word_value_t *flow_split_positional_input(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_positional_frame_t *frames, uint8_t owner, unsigned index,
    unsigned depth, shell_flow_positional_frame_t frame,
    shell_reached_positional_named_lookup_fn lookup, void *context,
    shell_reached_vector_cache_t *cache, uint32_t *remaining, bool *limited);

/* Keep exact finite intervals until their upper limit exceeds the bounded
 * coordinate model. The sentinel is unbounded, not 255 actual arguments. */
static void flow_positional_add_range(unsigned *lo, unsigned *hi, size_t lower,
                                      size_t upper) {
  *lo = lower > SHELL_DEP_MAX_TOKENS - *lo ? SHELL_DEP_MAX_TOKENS
                                           : *lo + (unsigned)lower;
  if (*hi == UINT8_MAX || upper > SHELL_DEP_MAX_TOKENS - *hi)
    *hi = UINT8_MAX;
  else
    *hi += (unsigned)upper;
}
static size_t flow_positive_slice_count(size_t count,
                                        shell_word_positional_slice_t slice) {
  if (slice.bounded && !slice.limit)
    return 0u;
  size_t before = slice.offset ? slice.offset - 1u : 0u;
  size_t fields = count > before ? count - before : 0u;
  return slice.bounded && fields > slice.limit ? slice.limit : fields;
}

bool shell_reached_positional_frames_bound_limited(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    shell_flow_positional_frame_t frames[SHELL_DEP_MAX_NODES],
    uint32_t *remaining, shell_reached_positional_named_lookup_fn lookup,
    void *context) {
  const shell_flow_positional_frame_t unknown = {.owner = SHELL_FLOW_NO_OWNER,
                                                 .skipped = 0u,
                                                 .count = UINT8_MAX,
                                                 .maximum = UINT8_MAX};
  for (unsigned j = 0; j < SHELL_DEP_MAX_NODES; ++j)
    frames[j] = unknown;
  if (!schedule->acyclic)
    return true;
  bool limited = false;
  shell_flow_owner_set_t setters = {0}, seen = {0};
  uint8_t setter_counts[SHELL_DEP_MAX_NODES];
  uint8_t setter_vectors[SHELL_DEP_MAX_NODES] = {0};
  uint8_t setter_slices[SHELL_DEP_MAX_NODES] = {0};
  memset(setter_counts, UINT8_MAX, sizeof setter_counts);
  for (uint8_t owner = 0; owner < dep->node_count; ++owner) {
    if (dep->nodes[owner].type != SHELL_NODE_CMD)
      continue;
    const shell_dep_cmd_t *cmd = &dep->nodes[owner].cmd;
    unsigned head = cmd->effective_command_token;
    if (!cmd->effective_command_known || head >= cmd->token_count ||
        !shell_source_word_static_equals(cmd->tokens[head],
                                         cmd->token_lens[head], "set"))
      continue;
    for (unsigned j = head + 1u; j < cmd->token_count; ++j) {
      uint64_t cost = (uint64_t)cmd->token_lens[j] + 1u;
      if (cost > *remaining)
        return false;
      *remaining -= (uint32_t)cost;
    }
    unsigned first, count, vectors, slices;
    if (shell_dep_literal_positional_set(cmd, &first)) {
      shell_flow_owner_insert(&setters, owner);
      setter_counts[owner] = (uint8_t)(cmd->token_count - first);
    } else if (shell_dep_positional_set_shape(cmd, &count, &vectors, &slices)) {
      setter_counts[owner] = (uint8_t)count;
      setter_vectors[owner] = (uint8_t)vectors;
      setter_slices[owner] = (uint8_t)slices;
    }
  }
  shell_flow_point_set_t reached = {0};
  shell_flow_positional_frame_t incoming[SHELL_FLOW_MAX_POINTS];
  incoming[SHELL_FLOW_ENTRY_ID] = unknown;
  shell_flow_point_insert(&reached, SHELL_FLOW_ENTRY_ID);
  for (uint16_t j = 0; j < schedule->order.count; ++j) {
    uint16_t at = schedule->order.points[j];
    if (!shell_flow_point_contains(&reached, at))
      continue;
    const shell_flow_point_t *point = &flow->points[at];
    shell_flow_positional_frame_t frame = incoming[at];
    uint8_t owner = point->owner;
    const shell_dep_cmd_t *cmd =
        owner < dep->node_count && dep->nodes[owner].type == SHELL_NODE_CMD
            ? &dep->nodes[owner].cmd
            : NULL;
    if (cmd && (point->kind == SHELL_FLOW_INVOKE ||
                point->kind == SHELL_FLOW_PREDICATE ||
                point->kind == SHELL_FLOW_JOB_CAPTURE ||
                point->kind == SHELL_FLOW_ENTRY_SCALAR_STORE)) {
      if (shell_flow_owner_contains(&seen, owner)) {
        flow_positional_merge(dep, &frames[owner], frame, remaining, &limited);
      } else {
        shell_flow_owner_insert(&seen, owner);
        frames[owner] = frame;
      }
    }
    unsigned shift;
    bool shifting = cmd && shell_dep_literal_positional_shift(cmd, &shift);
    switch (point->kind) {
    case SHELL_FLOW_INVOKE:
      /* A protected vector in a certified set -- borrows the incoming
       * count/frame before the successful replacement. No other mutator
       * or failed request may carry that observation through. */
      if (!(cmd && (setter_vectors[owner] || setter_slices[owner])) &&
          !flow_positional_invocation_preserves(cmd, shifting))
        frame = unknown;
      break;
    case SHELL_FLOW_RETURN_FAILURE:
      if (cmd && (setter_vectors[owner] || setter_slices[owner]))
        frame = unknown;
      break;
    case SHELL_FLOW_RETURN_SUCCESS:
      if (cmd && setter_counts[owner] != UINT8_MAX) {
        unsigned vectors = setter_vectors[owner], fixed = setter_counts[owner];
        if (setter_slices[owner]) {
          unsigned input_lo = shell_flow_positional_minimum(frame);
          unsigned input_hi = shell_flow_positional_maximum(frame);
          unsigned lo = fixed, hi = fixed;
          if (vectors)
            flow_positional_add_range(
                &lo, &hi, vectors * input_lo,
                input_hi == UINT8_MAX ? UINT8_MAX : vectors * input_hi);
          for (unsigned token = cmd->effective_command_token + 2u;
               token < cmd->token_count; ++token) {
            if (shell_word_bare_split_reference(cmd->tokens[token],
                                                cmd->token_lens[token])) {
              const char *name;
              size_t width;
              unsigned source;
              if (!lookup) {
                flow_positional_add_range(&lo, &hi, 0u, UINT8_MAX);
                continue;
              }
              shell_reached_vector_cache_t cache = {0};
              const shell_dep_word_value_t *value = NULL;
              if (shell_word_bare_plain_scalar_parameter(cmd->tokens[token],
                                                         cmd->token_lens[token],
                                                         &name, &width))
                value = shell_reached_split_named_materialize(
                    owner, name, width, dep->entry_character_mode, lookup,
                    context, &cache, remaining, &limited);
              else if (shell_word_bare_positional_reference(
                           cmd->tokens[token], cmd->token_lens[token], &source))
                value = flow_split_positional_input(
                    dep, flow, schedule, frames, owner, source, 0u, frame,
                    lookup, context, &cache, remaining, &limited);
              else if (shell_word_special_reference(cmd->tokens[token],
                                                    cmd->token_lens[token],
                                                    "@*", false))
                value = flow_split_frame_depth(dep, flow, schedule, frames,
                                               owner, frame, &cache, remaining,
                                               &limited, lookup, context, 0u);
              if (value)
                flow_positional_add_range(&lo, &hi, value->count, value->count);
              else
                flow_positional_add_range(&lo, &hi, 0u, UINT8_MAX);
              shell_reached_vector_destroy(&cache);
              continue;
            }
            unsigned repetitions;
            if (shell_word_repeated_positional_vectors(
                    cmd->tokens[token], cmd->token_lens[token], &repetitions)) {
              if (!*remaining)
                return false;
              --*remaining;
              /* Adjacent quoted lists concatenate their boundary fields;
               * repeating N fields r times is 0 for N=0, else 1+r*(N-1). */
              size_t lower = input_lo ? 1u + repetitions * (input_lo - 1u) : 0u;
              size_t upper = input_hi == UINT8_MAX ? UINT8_MAX
                             : input_hi ? 1u + repetitions * (input_hi - 1u)
                                        : 0u;
              flow_positional_add_range(&lo, &hi, lower, upper);
              continue;
            }
            shell_word_positional_slice_t slice;
            shell_word_positional_affix_t affix;
            if (shell_word_positional_affixes(cmd->tokens[token],
                                              cmd->token_lens[token], &affix)) {
              if (!*remaining)
                return false;
              --*remaining;
              /* Fixed affixes make an empty vector contribute one field;
               * otherwise the original first/last positions carry them. */
              size_t lower = input_lo ? input_lo : 1u;
              size_t upper = input_hi ? input_hi : 1u;
              flow_positional_add_range(&lo, &hi, lower, upper);
              continue;
            }
            if (!shell_word_quoted_positional_slice(
                    cmd->tokens[token], cmd->token_lens[token], &slice) ||
                slice.joined)
              continue;
            if (!*remaining)
              return false;
            --*remaining;
            if (!slice.negative) {
              size_t lower = flow_positive_slice_count(input_lo, slice);
              size_t upper = input_hi != UINT8_MAX
                                 ? flow_positive_slice_count(input_hi, slice)
                             : slice.bounded ? slice.limit
                                             : UINT8_MAX;
              flow_positional_add_range(&lo, &hi, lower, upper);
            } else {
              /* Negative offsets measure from one past the last argument.
               * Exactly -(N+1) includes the independent $0. Its bytes are
               * unavailable, but its single field is counted accurately. */
              size_t fields = slice.offset;
              if (slice.bounded && slice.limit < fields)
                fields = slice.limit;
              size_t lower =
                  slice.offset <= (size_t)input_lo + 1u ? fields : 0u;
              size_t upper =
                  input_hi == UINT8_MAX || slice.offset <= (size_t)input_hi + 1u
                      ? fields
                      : 0u;
              flow_positional_add_range(&lo, &hi, lower, upper);
            }
          }
          frame = (shell_flow_positional_frame_t){
              .owner = SHELL_FLOW_NO_OWNER,
              .count = lo == hi ? (uint8_t)lo : UINT8_MAX,
              .minimum = (uint8_t)lo,
              .maximum = (uint8_t)hi};
        } else if (!vectors) {
          frame = (shell_flow_positional_frame_t){
              .owner = shell_flow_owner_contains(&setters, owner)
                           ? owner
                           : SHELL_FLOW_NO_OWNER,
              .skipped = 0u,
              .count = (uint8_t)fixed};
        } else if (vectors == 1u && !fixed) {
          /* Exactly set -- "$@" is the identity on the actual frame. */
        } else {
          /* Independent copies of the actual list have affine cardinality,
           * even when a guard established just a lower or upper bound. */
          unsigned lower =
              fixed + vectors * shell_flow_positional_minimum(frame);
          unsigned upper = shell_flow_positional_maximum(frame);
          upper = upper == UINT8_MAX ? UINT8_MAX : fixed + vectors * upper;
          if (lower > SHELL_DEP_MAX_TOKENS)
            lower = SHELL_DEP_MAX_TOKENS;
          if (upper > SHELL_DEP_MAX_TOKENS)
            upper = UINT8_MAX;
          frame = (shell_flow_positional_frame_t){
              .owner = SHELL_FLOW_NO_OWNER,
              .minimum = (uint8_t)lower,
              .maximum = (uint8_t)upper,
              .count = lower == upper ? (uint8_t)lower : UINT8_MAX};
        }
        if (frame.count != UINT8_MAX &&
            !(vectors == 1u && !fixed && !setter_slices[owner])) {
          frame.identity = at + 1u;
          frame.identity_skipped = 0u;
        }
      } else if (shifting) {
        unsigned lo = shell_flow_positional_minimum(frame);
        unsigned hi = shell_flow_positional_maximum(frame);
        if (hi != UINT8_MAX && shift > hi)
          frame = unknown;
        else {
          lo = lo > shift ? lo - shift : 0u;
          if (hi != UINT8_MAX)
            hi -= shift;
          frame.minimum = (uint8_t)lo;
          frame.maximum = (uint8_t)hi;
          frame.count = hi == lo ? (uint8_t)hi : UINT8_MAX;
          if (frame.owner != SHELL_FLOW_NO_OWNER)
            frame.skipped += (uint8_t)shift;
          if (frame.identity)
            frame.identity_skipped += (uint8_t)shift;
        }
      }
      break;
    case SHELL_FLOW_FILE_SETUP:
      if (!cmd || !shell_dep_literal_setup_preserves_scalars(cmd))
        frame = unknown;
      break;
    case SHELL_FLOW_SCOPE_ENTRY:
    case SHELL_FLOW_SCOPE_RESTORE:
    case SHELL_FLOW_PIPELINE_STATUS:
      frame = unknown;
      break;
    default:
      break;
    }
    if (limited)
      return false;
    for (uint8_t e = 0; e < point->successor_count; ++e) {
      uint16_t to = point->successor[e];
      shell_flow_positional_frame_t outgoing =
          flow_positional_guard_frame(cmd, point, e, frame);
      if (!shell_flow_point_contains(&reached, to)) {
        incoming[to] = outgoing;
        shell_flow_point_insert(&reached, to);
      } else
        flow_positional_merge(dep, &incoming[to], outgoing, remaining,
                              &limited);
    }
    if (limited)
      return false;
  }
  return true;
}

bool shell_flow_positional_frames_limited(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    shell_flow_positional_frame_t frames[SHELL_DEP_MAX_NODES],
    uint32_t *remaining) {
  return shell_reached_positional_frames_bound_limited(
      dep, flow, schedule, frames, remaining, NULL, NULL);
}

void shell_flow_positional_frames(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    shell_flow_positional_frame_t frames[SHELL_DEP_MAX_NODES]) {
  uint32_t remaining = UINT32_MAX;
  (void)shell_flow_positional_frames_limited(dep, flow, schedule, frames,
                                             &remaining);
}

enum {
  SHELL_REACHED_VECTOR_CAPACITY = 8192u,
  SHELL_REACHED_VECTOR_CACHE = 2u * SHELL_REACHED_VECTOR_CAPACITY,
};

struct shell_reached_vector_row {
  shell_reached_vector_row_t *next;
  shell_dep_word_value_t value;
  shell_flow_positional_frame_t frame;
  unsigned char bytes[];
};

const shell_dep_word_value_t *shell_reached_vector_materialize(
    const shell_dep_graph_t *dep, shell_flow_positional_frame_t frame,
    shell_reached_vector_cache_t *cache, uint32_t *remaining, bool *limited) {
  /* frame came from the certified literal-set traversal. */
  for (const shell_reached_vector_row_t *row = cache->rows; row;
       row = row->next)
    if (row->frame.owner == frame.owner &&
        row->frame.skipped == frame.skipped && row->frame.count == frame.count)
      return &row->value;
  const shell_dep_cmd_t *setter =
      frame.count ? &dep->nodes[frame.owner].cmd : NULL;
  unsigned first =
      setter ? setter->effective_command_token + 2u + frame.skipped : 0u;
  unsigned char bytes[SHELL_REACHED_VECTOR_CAPACITY];
  char scratch[SHELL_REACHED_VECTOR_CAPACITY];
  size_t used = 0u, fields = 0u, display = 0u;
  for (unsigned j = first; j < first + frame.count; ++j) {
    uint64_t cost = (uint64_t)setter->token_lens[j] + 1u;
    if (cost > *remaining) {
      *limited = true;
      return NULL;
    }
    *remaining -= (uint32_t)cost;
    size_t width, encoded;
    if (!shell_word_write_static_argument(setter->tokens[j],
                                          setter->token_lens[j], scratch,
                                          sizeof scratch, &width) ||
        shell_netstring_write(bytes + used, sizeof bytes - used, scratch, width,
                              &encoded) != SHELL_NETSTRING_OK)
      return NULL;
    display += fields != 0u;
    for (size_t t = 0; t < width; ++t)
      display +=
          shell_expand_display_byte_plain((unsigned char)scratch[t]) ? 1u : 4u;
    used += encoded;
    ++fields;
  }
  size_t size = sizeof(shell_reached_vector_row_t) + used;
  if (size > SHELL_REACHED_VECTOR_CACHE - cache->bytes)
    return NULL;
  shell_reached_vector_row_t *row = malloc(size);
  if (!row)
    return NULL;
  row->frame = frame;
  memcpy(row->bytes, bytes, used);
  row->value = (shell_dep_word_value_t){.netargv = (const char *)row->bytes,
                                        .length = used,
                                        .count = fields,
                                        .display_length = display,
                                        .resolved = true,
                                        .dynamic = true,
                                        .pathname_quote_protected = true};
  if (fields) {
    shell_netstring_iter_t iter;
    shell_netstring_view_t field;
    if (shell_netstring_iter_init(&iter, row->bytes, used) !=
            SHELL_NETSTRING_OK ||
        shell_netstring_iter_next(&iter, &field) != SHELL_NETSTRING_OK) {
      free(row);
      return NULL;
    }
    row->value.first = (const char *)field.payload;
    row->value.first_length = field.payload_length;
  }
  row->next = cache->rows;
  cache->rows = row;
  cache->bytes += size;
  return &row->value;
}

/* Intern a complete actual derived netargv record in the same bounded
 * byte arena as ordinary frames. Source coordinates remain occurrence-local. */
static SHELL_NONNULL(1, 2, 4, 5) const shell_dep_word_value_t
    *reached_netargv_materialize_mode(shell_reached_vector_cache_t *cache,
                                      const unsigned char *bytes, size_t used,
                                      uint32_t *remaining, bool *limited,
                                      bool split) {
  for (const shell_reached_vector_row_t *row = cache->rows; row;
       row = row->next) {
    if (row->value.length != used ||
        row->value.pathname_quote_protected == split)
      continue;
    if (used + 1u > *remaining) {
      *limited = true;
      return NULL;
    }
    *remaining -= (uint32_t)(used + 1u);
    if (!used || !memcmp(row->value.netargv, bytes, used))
      return &row->value;
  }
  size_t size = sizeof(shell_reached_vector_row_t) + used;
  if (size > SHELL_REACHED_VECTOR_CACHE - cache->bytes)
    return NULL;
  shell_reached_vector_row_t *row = malloc(size);
  if (!row)
    return NULL;
  memcpy(row->bytes, bytes, used);
  row->frame = (shell_flow_positional_frame_t){.owner = SHELL_FLOW_NO_OWNER,
                                               .skipped = 0u,
                                               .count = UINT8_MAX,
                                               .maximum = UINT8_MAX};
  row->value = (shell_dep_word_value_t){
      .netargv = (const char *)row->bytes,
      .length = used,
      .resolved = true,
      .dynamic = true,
      .pathname_quote_protected = !split,
      .pathname_evidence = split ? SHELL_WORD_PATHNAME_LITERAL_FIELDS
                                 : SHELL_WORD_PATHNAME_UNCLASSIFIED};
  shell_netstring_iter_t iter;
  shell_netstring_view_t field;
  if (shell_netstring_iter_init(&iter, row->bytes, used) !=
      SHELL_NETSTRING_OK) {
    free(row);
    return NULL;
  }
  while (shell_netstring_iter_next(&iter, &field) == SHELL_NETSTRING_OK) {
    if (!row->value.count) {
      row->value.first = (const char *)field.payload;
      row->value.first_length = field.payload_length;
    }
    row->value.display_length += row->value.count != 0u;
    ++row->value.count;
    for (size_t j = 0; j < field.payload_length; ++j)
      row->value.display_length +=
          shell_expand_display_byte_plain(field.payload[j]) ? 1u : 4u;
  }
  row->next = cache->rows;
  cache->rows = row;
  cache->bytes += size;
  return &row->value;
}

static SHELL_NONNULL(1, 2, 4, 5) const shell_dep_word_value_t
    *reached_netargv_materialize(shell_reached_vector_cache_t *cache,
                                 const unsigned char *bytes, size_t used,
                                 uint32_t *remaining, bool *limited) {
  return reached_netargv_materialize_mode(cache, bytes, used, remaining,
                                          limited, false);
}

typedef struct {
  unsigned char bytes[SHELL_REACHED_VECTOR_CAPACITY];
  size_t used;
} reached_split_output_t;

static bool reached_split_field(const char *bytes, size_t length,
                                void *context) {
  reached_split_output_t *output = context;
  size_t encoded;
  if (shell_netstring_write(output->bytes + output->used,
                            sizeof output->bytes - output->used, bytes, length,
                            &encoded) != SHELL_NETSTRING_OK)
    return false;
  output->used += encoded;
  return true;
}

const shell_dep_word_value_t *shell_reached_split_scalar_materialize(
    const char *bytes, size_t length, const char *ifs, size_t ifs_length,
    shell_dep_entry_character_mode_t mode, shell_reached_vector_cache_t *cache,
    uint32_t *remaining, bool *limited) {
  if (length > *remaining || ifs_length >= *remaining - length) {
    *limited = true;
    return NULL;
  }
  *remaining -= (uint32_t)(length + ifs_length + 1u);
  reached_split_output_t output = {0};
  /* An unknown character mode must agree on every actual unquoted field,
   * not just the count. Only a multibyte IFS alphabet needs both replays. */
  bool high = false;
  for (size_t j = 0; j < ifs_length; ++j)
    high |= (unsigned char)ifs[j] >= 128u;
  if (mode == SHELL_DEP_ENTRY_CHARACTERS_EITHER && high) {
    if (length > *remaining || ifs_length >= *remaining - length) {
      *limited = true;
      return NULL;
    }
    *remaining -= (uint32_t)(length + ifs_length + 1u);
    reached_split_output_t other = {0};
    if (!shell_word_split_scalar_fields(bytes, length, ifs, ifs_length,
                                        SHELL_DEP_ENTRY_CHARACTERS_C_POSIX,
                                        reached_split_field, &other) ||
        !shell_word_split_scalar_fields(bytes, length, ifs, ifs_length,
                                        SHELL_DEP_ENTRY_CHARACTERS_UTF8,
                                        reached_split_field, &output) ||
        output.used != other.used ||
        memcmp(output.bytes, other.bytes, output.used))
      return NULL;
    return reached_netargv_materialize_mode(cache, output.bytes, output.used,
                                            remaining, limited, true);
  }
  if (!shell_word_split_scalar_fields(bytes, length, ifs, ifs_length, mode,
                                      reached_split_field, &output))
    return NULL;
  return reached_netargv_materialize_mode(cache, output.bytes, output.used,
                                          remaining, limited, true);
}

const shell_dep_word_value_t *shell_reached_split_named_materialize(
    uint8_t owner, const char *name, size_t width,
    shell_dep_entry_character_mode_t mode,
    shell_reached_positional_named_lookup_fn lookup, void *context,
    shell_reached_vector_cache_t *cache, uint32_t *remaining, bool *limited) {
  const char *bytes = NULL;
  size_t length = 0u;
  shell_word_scalar_binding_t binding =
      lookup(owner, name, width, &bytes, &length, remaining, limited, context);
  return shell_reached_split_bound_scalar_materialize(
      owner, binding, bytes, length, mode, lookup, context, cache, remaining,
      limited);
}

const shell_dep_word_value_t *shell_reached_split_bound_scalar_materialize(
    uint8_t owner, shell_word_scalar_binding_t binding, const char *bytes,
    size_t length, shell_dep_entry_character_mode_t mode,
    shell_reached_positional_named_lookup_fn lookup, void *context,
    shell_reached_vector_cache_t *cache, uint32_t *remaining, bool *limited) {
  const char *ifs;
  size_t ifs_length;
  if (*limited)
    return NULL;
  if (binding == SHELL_WORD_SCALAR_UNSET ||
      binding == SHELL_WORD_SCALAR_EMPTY_OR_UNSET ||
      (binding == SHELL_WORD_SCALAR_SET && !length))
    return shell_reached_split_scalar_materialize("", 0u, "", 0u, mode, cache,
                                                  remaining, limited);
  if (binding != SHELL_WORD_SCALAR_SET ||
      length > SHELL_REACHED_VECTOR_CAPACITY)
    return NULL;
  char snapshot[SHELL_REACHED_VECTOR_CAPACITY];
  memcpy(snapshot, bytes, length);
  shell_word_scalar_binding_t separator =
      lookup(owner, "IFS", 3u, &ifs, &ifs_length, remaining, limited, context);
  if (*limited)
    return NULL;
  if (separator == SHELL_WORD_SCALAR_UNSET) {
    ifs = " \t\n";
    ifs_length = 3u;
  } else if (separator != SHELL_WORD_SCALAR_SET)
    return NULL;
  return shell_reached_split_scalar_materialize(
      snapshot, length, ifs, ifs_length, mode, cache, remaining, limited);
}

const shell_dep_word_value_t *shell_reached_selected_vector_materialize_bound(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_positional_frame_t *frames, uint8_t owner,
    shell_flow_positional_frame_t frame, shell_reached_vector_cache_t *cache,
    uint32_t *remaining, bool *limited,
    shell_reached_positional_named_lookup_fn lookup, void *context) {
  if (frame.owner != SHELL_FLOW_NO_OWNER || !frame.count)
    return shell_reached_vector_materialize(dep, frame, cache, remaining,
                                            limited);
  if (frame.count == UINT8_MAX)
    return NULL;
  unsigned char bytes[SHELL_REACHED_VECTOR_CAPACITY];
  char field[SHELL_REACHED_VECTOR_CAPACITY];
  size_t used = 0u;
  for (unsigned index = 1u; index <= frame.count; ++index) {
    size_t width, encoded;
    bool known;
    if (!shell_reached_positional_field_with_bindings_limited(
            dep, flow, schedule, frames, owner, frame.skipped + index, field,
            sizeof field, &width, &known, remaining, lookup, context)) {
      *limited = true;
      return NULL;
    }
    if (!known ||
        shell_netstring_write(bytes + used, sizeof bytes - used, field, width,
                              &encoded) != SHELL_NETSTRING_OK)
      return NULL;
    used += encoded;
  }
  return reached_netargv_materialize(cache, bytes, used, remaining, limited);
}

const shell_dep_word_value_t *shell_reached_selected_vector_materialize(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_positional_frame_t *frames, uint8_t owner,
    shell_flow_positional_frame_t frame, shell_reached_vector_cache_t *cache,
    uint32_t *remaining, bool *limited) {
  return shell_reached_selected_vector_materialize_bound(
      dep, flow, schedule, frames, owner, frame, cache, remaining, limited,
      NULL, NULL);
}

const shell_dep_word_value_t *shell_reached_affixed_vector_materialize(
    const shell_dep_graph_t *dep, shell_flow_positional_frame_t frame,
    const shell_word_positional_affix_t *affix,
    shell_reached_vector_cache_t *cache, uint32_t *remaining, bool *limited) {
  return shell_reached_affixed_value_materialize(
      shell_reached_vector_materialize(dep, frame, cache, remaining, limited),
      affix, cache, remaining, limited);
}

const shell_dep_word_value_t *shell_reached_affixed_value_materialize(
    const shell_dep_word_value_t *base,
    const shell_word_positional_affix_t *affix,
    shell_reached_vector_cache_t *cache, uint32_t *remaining, bool *limited) {
  if (!base)
    return NULL;
  size_t cost = base->length + affix->prefix_length + affix->suffix_length + 1u;
  if (cost > *remaining) {
    *limited = true;
    return NULL;
  }
  *remaining -= (uint32_t)cost;
  unsigned char bytes[SHELL_REACHED_VECTOR_CAPACITY];
  char scratch[SHELL_REACHED_VECTOR_CAPACITY];
  size_t used = 0u;
  if (!base->count) {
    size_t width = affix->prefix_length + affix->suffix_length;
    memcpy(scratch, affix->prefix, affix->prefix_length);
    memcpy(scratch + affix->prefix_length, affix->suffix, affix->suffix_length);
    if (shell_netstring_write(bytes, sizeof bytes, scratch, width, &used) !=
        SHELL_NETSTRING_OK)
      return NULL;
  } else {
    shell_netstring_iter_t iter;
    shell_netstring_view_t field;
    if (shell_netstring_iter_init(&iter, base->netargv, base->length) !=
        SHELL_NETSTRING_OK)
      return NULL;
    for (size_t n = 0; n < base->count; ++n) {
      if (shell_netstring_iter_next(&iter, &field) != SHELL_NETSTRING_OK)
        return NULL;
      size_t prefix = !n ? affix->prefix_length : 0u,
             suffix = n + 1u == base->count ? affix->suffix_length : 0u;
      if (prefix + suffix > sizeof scratch ||
          field.payload_length > sizeof scratch - prefix - suffix)
        return NULL;
      memcpy(scratch, affix->prefix, prefix);
      memcpy(scratch + prefix, field.payload, field.payload_length);
      memcpy(scratch + prefix + field.payload_length, affix->suffix, suffix);
      size_t encoded;
      if (shell_netstring_write(bytes + used, sizeof bytes - used, scratch,
                                prefix + field.payload_length + suffix,
                                &encoded) != SHELL_NETSTRING_OK)
        return NULL;
      used += encoded;
    }
  }
  return reached_netargv_materialize(cache, bytes, used, remaining, limited);
}

const shell_dep_word_value_t *shell_reached_repeated_vector_materialize(
    const shell_dep_graph_t *dep, shell_flow_positional_frame_t frame,
    unsigned repetitions, shell_reached_vector_cache_t *cache,
    uint32_t *remaining, bool *limited) {
  return shell_reached_repeated_value_materialize(
      shell_reached_vector_materialize(dep, frame, cache, remaining, limited),
      repetitions, cache, remaining, limited);
}

const shell_dep_word_value_t *shell_reached_repeated_value_materialize(
    const shell_dep_word_value_t *base, unsigned repetitions,
    shell_reached_vector_cache_t *cache, uint32_t *remaining, bool *limited) {
  if (!base || !base->count)
    return base;
  size_t fields = 1u + repetitions * (base->count - 1u);
  if (fields > SHELL_DEP_MAX_TOKENS)
    return NULL;
  uint64_t cost = (uint64_t)base->length * repetitions + fields;
  if (cost > *remaining) {
    *limited = true;
    return NULL;
  }
  *remaining -= (uint32_t)cost;
  unsigned char bytes[SHELL_REACHED_VECTOR_CAPACITY];
  char pending[SHELL_REACHED_VECTOR_CAPACITY];
  size_t used = 0u, width = 0u;
  for (unsigned j = 0; j < repetitions; ++j) {
    shell_netstring_iter_t iter;
    shell_netstring_view_t field;
    if (shell_netstring_iter_init(&iter, base->netargv, base->length) !=
        SHELL_NETSTRING_OK)
      return NULL;
    for (size_t n = 0; n < base->count; ++n) {
      if (shell_netstring_iter_next(&iter, &field) != SHELL_NETSTRING_OK)
        return NULL;
      /* Adjacent quoted lists concatenate the previous list's last field
       * and the next list's first field, even when either is empty. */
      if (n) {
        size_t encoded;
        if (shell_netstring_write(bytes + used, sizeof bytes - used, pending,
                                  width, &encoded) != SHELL_NETSTRING_OK)
          return NULL;
        used += encoded;
        width = 0u;
      }
      if (field.payload_length > sizeof pending - width)
        return NULL;
      memcpy(pending + width, field.payload, field.payload_length);
      width += field.payload_length;
    }
  }
  size_t encoded;
  if (shell_netstring_write(bytes + used, sizeof bytes - used, pending, width,
                            &encoded) != SHELL_NETSTRING_OK)
    return NULL;
  return reached_netargv_materialize(cache, bytes, used + encoded, remaining,
                                     limited);
}

void shell_reached_vector_destroy(shell_reached_vector_cache_t *cache) {
  while (cache->rows) {
    shell_reached_vector_row_t *row = cache->rows;
    cache->rows = row->next;
    free(row);
  }
  cache->bytes = 0u;
}

struct shell_reached_scalar_argument {
  shell_reached_scalar_argument_t *next;
  const shell_dep_word_value_t *value;
  uint8_t token;
};

/* A scalar record shares the same bounded immutable value arena as vectors,
 * including a one-field vector with identical actual bytes. It is not a
 * literal source certificate. Only demanded occurrence coordinates point to it.
 */
static SHELL_NONNULL(1, 2, 4, 5) const shell_dep_word_value_t
    *reached_scalar_materialize(shell_reached_vector_cache_t *cache,
                                const char *bytes, size_t length,
                                uint32_t *remaining, bool *limited) {
  for (const shell_reached_vector_row_t *row = cache->rows; row;
       row = row->next) {
    if (!row->value.pathname_quote_protected || row->value.count != 1u ||
        row->value.first_length != length)
      continue;
    if (length + 1u > *remaining) {
      *limited = true;
      return NULL;
    }
    *remaining -= (uint32_t)(length + 1u);
    if (!memcmp(row->value.first, bytes, length))
      return &row->value;
  }
  size_t encoded;
  if (shell_netstring_encoded_length(length, &encoded) != SHELL_NETSTRING_OK)
    return NULL;
  size_t size = sizeof(shell_reached_vector_row_t) + encoded;
  if (size > SHELL_REACHED_VECTOR_CACHE - cache->bytes)
    return NULL;
  shell_reached_vector_row_t *row = malloc(size);
  if (!row)
    return NULL;
  size_t written;
  if (shell_netstring_write(row->bytes, encoded, bytes, length, &written) !=
      SHELL_NETSTRING_OK) {
    free(row);
    return NULL;
  }
  size_t display = 0u;
  for (size_t j = 0; j < length; ++j)
    display +=
        shell_expand_display_byte_plain((unsigned char)bytes[j]) ? 1u : 4u;
  row->frame = (shell_flow_positional_frame_t){.owner = SHELL_FLOW_NO_OWNER,
                                               .skipped = 0u,
                                               .count = UINT8_MAX,
                                               .maximum = UINT8_MAX};
  row->value = (shell_dep_word_value_t){.netargv = (const char *)row->bytes,
                                        .length = written,
                                        .count = 1u,
                                        .display_length = display,
                                        .resolved = true,
                                        .dynamic = true,
                                        .pathname_quote_protected = true};
  shell_netstring_iter_t iter;
  shell_netstring_view_t field;
  if (shell_netstring_iter_init(&iter, row->bytes, written) !=
          SHELL_NETSTRING_OK ||
      shell_netstring_iter_next(&iter, &field) != SHELL_NETSTRING_OK) {
    free(row);
    return NULL;
  }
  row->value.first = (const char *)field.payload;
  row->value.first_length = field.payload_length;
  row->next = cache->rows;
  cache->rows = row;
  cache->bytes += size;
  return &row->value;
}

bool shell_reached_argument_record(
    shell_reached_vector_cache_t *cache,
    shell_reached_scalar_argument_t *map[SHELL_DEP_MAX_NODES], uint8_t owner,
    unsigned token, const shell_dep_word_value_t *value) {
  if (sizeof(shell_reached_scalar_argument_t) >
      SHELL_REACHED_VECTOR_CACHE - cache->bytes)
    return false;
  shell_reached_scalar_argument_t *entry = malloc(sizeof(*entry));
  if (!entry)
    return false;
  *entry = (shell_reached_scalar_argument_t){
      .next = map[owner], .value = value, .token = (uint8_t)token};
  map[owner] = entry;
  cache->bytes += sizeof(*entry);
  return true;
}

const shell_dep_word_value_t *shell_reached_argument_lookup(
    shell_reached_scalar_argument_t *const map[SHELL_DEP_MAX_NODES],
    uint8_t owner, unsigned token) {
  for (const shell_reached_scalar_argument_t *entry = map[owner]; entry;
       entry = entry->next)
    if (entry->token == token)
      return entry->value;
  return NULL;
}

void shell_reached_argument_map_clear(
    shell_reached_vector_cache_t *cache,
    shell_reached_scalar_argument_t *map[SHELL_DEP_MAX_NODES]) {
  for (unsigned owner = 0; owner < SHELL_DEP_MAX_NODES; ++owner)
    while (map[owner]) {
      shell_reached_scalar_argument_t *entry = map[owner];
      map[owner] = entry->next;
      cache->bytes -= sizeof(*entry);
      free(entry);
    }
}

bool shell_reached_positional_repeated_field(unsigned count,
                                             unsigned repetitions,
                                             unsigned selected, unsigned *first,
                                             unsigned *second,
                                             unsigned *copies) {
  if (!count || count > SHELL_DEP_MAX_TOKENS || repetitions < 2u ||
      repetitions > SHELL_DEP_MAX_TOKENS)
    return false;
  unsigned stride = count - 1u, fields = 1u + repetitions * stride;
  if (selected >= fields)
    return false;
  if (!stride ||
      (selected && selected + 1u != fields && !(selected % stride))) {
    *first = count;
    *second = 1u;
    *copies = stride ? 2u : repetitions;
  } else {
    *first = selected + 1u == fields ? count : selected % stride + 1u;
    *second = 0u;
    *copies = 1u;
  }
  return true;
}

bool shell_reached_positional_slice_frame(shell_flow_positional_frame_t *frame,
                                          shell_word_positional_slice_t slice) {
  if (slice.bounded && !slice.limit) {
    *frame = (shell_flow_positional_frame_t){
        .owner = SHELL_FLOW_NO_OWNER, .skipped = 0u, .count = 0u};
    return true;
  }
  if (frame->count == UINT8_MAX) {
    if (slice.negative)
      return false;
    unsigned lo = shell_flow_positional_minimum(*frame);
    unsigned hi = shell_flow_positional_maximum(*frame);
    size_t lower = flow_positive_slice_count(lo, slice);
    size_t upper = hi != UINT8_MAX ? flow_positive_slice_count(hi, slice)
                   : slice.bounded ? slice.limit
                                   : UINT8_MAX;
    if (lower != upper || upper > SHELL_DEP_MAX_TOKENS)
      return false;
    /* A finite invariant contribution is an exact selected span even
     * though its parent frame is not exact. An empty span reads no input. */
    if (lower &&
        (slice.offset - 1u > (size_t)SHELL_DEP_MAX_TOKENS - frame->skipped))
      return false;
    if (lower)
      frame->skipped += (uint8_t)(slice.offset - 1u);
    frame->count = (uint8_t)lower;
    return true;
  }
  size_t start, selected;
  if (!shell_word_positional_exact_slice(slice, frame->count, &start,
                                         &selected))
    return false;
  frame->skipped += (uint8_t)start;
  frame->count = (uint8_t)selected;
  return true;
}

static SHELL_NONNULL(1, 3) bool reached_positional_scalar(
    const shell_dep_cmd_t *cmd, unsigned token, unsigned *index) {
  if (shell_expand_positional_word(cmd->tokens[token],
                                   cmd->token_lens[token]) ==
      SHELL_POSITIONAL_WORD_JOINED) {
    *index = SHELL_WORD_POSITIONAL_JOINED_REQUEST;
    return true;
  }
  if (shell_word_special_reference(cmd->tokens[token], cmd->token_lens[token],
                                   "#", true)) {
    *index = 0u;
    return true;
  }
  return shell_word_quoted_positional_reference(cmd->tokens[token],
                                                cmd->token_lens[token], index);
}

static SHELL_NONNULL(1, 4, 5, 6, 7) bool reached_positional_scalar_bytes(
    const shell_dep_graph_t *dep, shell_flow_positional_frame_t frame,
    unsigned index, char scratch[SHELL_REACHED_VECTOR_CAPACITY],
    size_t *written, uint32_t *remaining, bool *limited) {
  if (index == SHELL_WORD_POSITIONAL_JOINED_REQUEST) {
    /* No separator is needed for zero or one position, independently
     * of the current IFS and its character mode. Both cases contribute
     * one actual quoted scalar, not a possibly empty vector. */
    if (!frame.count) {
      *written = 0u;
      return true;
    }
    if (frame.count != 1u)
      return false;
    index = 1u;
  }
  if (!index) {
    if (frame.count == UINT8_MAX)
      return false;
    unsigned number = frame.count;
    size_t used = 0u;
    if (number >= 10u)
      scratch[used++] = (char)('0' + number / 10u);
    scratch[used++] = (char)('0' + number % 10u);
    *written = used;
    return true;
  }
  if (frame.owner == SHELL_FLOW_NO_OWNER || index > frame.count)
    return false;
  const shell_dep_cmd_t *setter = &dep->nodes[frame.owner].cmd;
  unsigned token = setter->effective_command_token + 1u + frame.skipped + index;
  uint64_t cost = (uint64_t)setter->token_lens[token] + 1u;
  if (cost > *remaining) {
    *limited = true;
    return false;
  }
  *remaining -= (uint32_t)cost;
  return shell_word_write_static_argument(
      setter->tokens[token], setter->token_lens[token], scratch,
      SHELL_REACHED_VECTOR_CAPACITY, written);
}

bool shell_reached_positional_join(const shell_dep_graph_t *dep,
                                   shell_flow_positional_frame_t frame,
                                   const char *separator,
                                   size_t separator_width, char *out,
                                   size_t capacity, size_t *written,
                                   uint32_t *remaining, bool *limited) {
  /* The caller supplied an actual representative of the remaining frame. */
  if (!frame.count) {
    *written = 0u;
    return true;
  }
  const shell_dep_cmd_t *setter = &dep->nodes[frame.owner].cmd;
  unsigned first = setter->effective_command_token + 2u + frame.skipped;
  size_t used = 0u;
  for (unsigned j = first; j < first + frame.count; ++j) {
    uint64_t cost = (uint64_t)setter->token_lens[j] + 1u;
    if (cost > *remaining) {
      *limited = true;
      return false;
    }
    *remaining -= (uint32_t)cost;
    if (j != first && separator_width) {
      if (separator_width > capacity - used)
        return false;
      memcpy(out + used, separator, separator_width);
      used += separator_width;
    }
    size_t decoded;
    if (!shell_word_write_static_argument(setter->tokens[j],
                                          setter->token_lens[j], out + used,
                                          capacity - used, &decoded))
      return false;
    used += decoded;
  }
  *written = used;
  return true;
}

bool shell_reached_positional_join_selected_bound(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_positional_frame_t *frames, uint8_t owner,
    shell_flow_positional_frame_t frame, const char *separator,
    size_t separator_width, char *out, size_t capacity, size_t *written,
    uint32_t *remaining, bool *limited,
    shell_reached_positional_named_lookup_fn lookup, void *context) {
  if (frame.owner != SHELL_FLOW_NO_OWNER || !frame.count)
    return shell_reached_positional_join(dep, frame, separator, separator_width,
                                         out, capacity, written, remaining,
                                         limited);
  if (frame.count == UINT8_MAX)
    return false;
  size_t used = 0u;
  for (unsigned index = 1u; index <= frame.count; ++index) {
    if (index > 1u && separator_width) {
      if (separator_width > capacity - used)
        return false;
      memcpy(out + used, separator, separator_width);
      used += separator_width;
    }
    size_t width;
    bool known;
    if (!shell_reached_positional_field_with_bindings_limited(
            dep, flow, schedule, frames, owner, frame.skipped + index,
            out + used, capacity - used, &width, &known, remaining, lookup,
            context)) {
      *limited = true;
      return false;
    }
    if (!known)
      return false;
    used += width;
  }
  *written = used;
  return true;
}

static bool flow_positional_field_impl(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_positional_frame_t *frames, uint8_t owner, unsigned index,
    char *destination, size_t capacity, size_t *written, bool *known,
    uint32_t *remaining, unsigned depth, bool measure,
    shell_reached_positional_named_lookup_fn lookup, void *lookup_context,
    shell_reached_positional_project_fn project, void *project_context,
    bool completed);

static const shell_dep_word_value_t *flow_split_frame_join_and_project(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_positional_frame_t *frames, uint8_t owner,
    shell_flow_positional_frame_t frame, shell_reached_vector_cache_t *cache,
    uint32_t *remaining, bool *limited,
    shell_reached_positional_named_lookup_fn lookup, void *context,
    unsigned depth, const char *ifs, size_t ifs_length,
    shell_dep_entry_character_mode_t mode) {
  char alphabet[SHELL_REACHED_VECTOR_CAPACITY],
      joined[SHELL_REACHED_VECTOR_CAPACITY];
  size_t width, separator_width;
  if (ifs_length > sizeof alphabet ||
      !shell_word_positional_join_width(ifs, ifs_length, mode,
                                        &separator_width))
    return NULL;
  memcpy(alphabet, ifs, ifs_length);
  width = 0u;
  for (unsigned j = 0; j < frame.count; ++j) {
    if (j) {
      if (separator_width > sizeof joined - width)
        return NULL;
      memcpy(joined + width, alphabet, separator_width);
      width += separator_width;
    }
    bool known;
    size_t field_width;
    if (frame.owner != SHELL_FLOW_NO_OWNER) {
      /* A literal representative uses its own original skipped coordinate.
       * Reverse demand instead starts at the current invocation and already
       * walks every shift. Never apply the representative offset twice. */
      char field[SHELL_REACHED_VECTOR_CAPACITY];
      known = reached_positional_scalar_bytes(dep, frame, j + 1u, field,
                                              &field_width, remaining, limited);
      if (known && field_width <= sizeof joined - width)
        memcpy(joined + width, field, field_width);
    } else if (!flow_positional_field_impl(
                   dep, flow, schedule, frames, owner, frame.skipped + j + 1u,
                   joined + width, sizeof joined - width, &field_width, &known,
                   remaining, depth + 1u, false, lookup, context, NULL, NULL,
                   false)) {
      *limited = true;
      return NULL;
    }
    if (!known || field_width > sizeof joined - width)
      return NULL;
    width += field_width;
  }
  return shell_reached_split_scalar_materialize(
      joined, width, alphabet, ifs_length, mode, cache, remaining, limited);
}

static const shell_dep_word_value_t *flow_split_frame_depth(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_positional_frame_t *frames, uint8_t owner,
    shell_flow_positional_frame_t frame, shell_reached_vector_cache_t *cache,
    uint32_t *remaining, bool *limited,
    shell_reached_positional_named_lookup_fn lookup, void *context,
    unsigned depth) {
  if (depth >= 8u || frame.count == UINT8_MAX)
    return NULL;
  if (!frame.count)
    return shell_reached_split_scalar_materialize(
        "", 0u, "", 0u, dep->entry_character_mode, cache, remaining, limited);
  const char *ifs;
  size_t ifs_length;
  shell_word_scalar_binding_t separator =
      lookup(owner, "IFS", 3u, &ifs, &ifs_length, remaining, limited, context);
  if (*limited)
    return NULL;
  if (separator == SHELL_WORD_SCALAR_UNSET) {
    ifs = " \t\n";
    ifs_length = 3u;
  } else if (separator != SHELL_WORD_SCALAR_SET)
    return NULL;
  if (!ifs_length) {
    /* Without a splitting alphabet, unquoted list expansion still keeps
     * the original field boundaries, but discards null fields. */
    reached_split_output_t out = {0};
    for (unsigned j = 0; j < frame.count; ++j) {
      char field[SHELL_REACHED_VECTOR_CAPACITY];
      size_t width;
      bool known;
      if (frame.owner != SHELL_FLOW_NO_OWNER)
        known = reached_positional_scalar_bytes(dep, frame, j + 1u, field,
                                                &width, remaining, limited);
      else if (!flow_positional_field_impl(
                   dep, flow, schedule, frames, owner, frame.skipped + j + 1u,
                   field, sizeof field, &width, &known, remaining, depth + 1u,
                   false, lookup, context, NULL, NULL, false)) {
        *limited = true;
        return NULL;
      }
      if (!known || width >= *remaining) {
        *limited |= known && width >= *remaining;
        return NULL;
      }
      *remaining -= (uint32_t)(width + 1u);
      if (!shell_word_split_scalar_fields(field, width, "", 0u,
                                          dep->entry_character_mode,
                                          reached_split_field, &out))
        return NULL;
    }
    return reached_netargv_materialize_mode(cache, out.bytes, out.used,
                                            remaining, limited, true);
  }
  if (dep->entry_character_mode == SHELL_DEP_ENTRY_CHARACTERS_EITHER &&
      (unsigned char)ifs[0] >= 128u) {
    /* The join's separator and the subsequent splitting both depend on
     * character mode. Certify the same complete logical argv in both. */
    const shell_dep_word_value_t *c = flow_split_frame_join_and_project(
        dep, flow, schedule, frames, owner, frame, cache, remaining, limited,
        lookup, context, depth, ifs, ifs_length,
        SHELL_DEP_ENTRY_CHARACTERS_C_POSIX);
    if (!c || *limited)
      return NULL;
    const shell_dep_word_value_t *utf8 = flow_split_frame_join_and_project(
        dep, flow, schedule, frames, owner, frame, cache, remaining, limited,
        lookup, context, depth, ifs, ifs_length,
        SHELL_DEP_ENTRY_CHARACTERS_UTF8);
    if (!utf8 || *limited || c->length != utf8->length ||
        c->length > *remaining) {
      if (utf8 && c->length > *remaining)
        *limited = true;
      return NULL;
    }
    *remaining -= (uint32_t)c->length;
    return !memcmp(c->netargv, utf8->netargv, c->length) ? c : NULL;
  }
  return flow_split_frame_join_and_project(
      dep, flow, schedule, frames, owner, frame, cache, remaining, limited,
      lookup, context, depth, ifs, ifs_length, dep->entry_character_mode);
}

const shell_dep_word_value_t *shell_reached_split_frame_materialize(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_positional_frame_t *frames, uint8_t owner,
    shell_flow_positional_frame_t frame, shell_reached_vector_cache_t *cache,
    uint32_t *remaining, bool *limited,
    shell_reached_positional_named_lookup_fn lookup, void *context) {
  return flow_split_frame_depth(dep, flow, schedule, frames, owner, frame,
                                cache, remaining, limited, lookup, context, 0u);
}

bool shell_reached_positional_join_selected(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_positional_frame_t *frames, uint8_t owner,
    shell_flow_positional_frame_t frame, const char *separator,
    size_t separator_width, char *out, size_t capacity, size_t *written,
    uint32_t *remaining, bool *limited) {
  return shell_reached_positional_join_selected_bound(
      dep, flow, schedule, frames, owner, frame, separator, separator_width,
      out, capacity, written, remaining, limited, NULL, NULL);
}

struct shell_reached_name_row {
  char *name;
  size_t width;
  uint8_t documents[SHELL_DEP_MAX_NODES], byte_counts[SHELL_DEP_MAX_NODES];
  shell_flow_owner_set_t unset, set_opaque, set_nonempty, nullish, set_empty;
};

shell_word_scalar_binding_t shell_reached_named_binding(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule,
    shell_reached_positional_arguments_t *view, const char *name, size_t width,
    uint8_t owner, const char **value, size_t *length, uint32_t *remaining,
    bool *limited) {
  if (!view->literal_catalog) {
    uint32_t charge = dep->edge_count + 4u * flow->point_count;
    if (charge > *remaining) {
      *limited = true;
      return SHELL_WORD_SCALAR_UNKNOWN;
    }
    *remaining -= charge;
    view->literal_catalog = calloc(1u, sizeof(*view->literal_catalog));
    if (!view->literal_catalog)
      return SHELL_WORD_SCALAR_UNKNOWN;
    if (!shell_flow_literal_scalar_catalog_build_limited(
            dep, flow, view->literal_catalog, remaining)) {
      *limited = true;
      return SHELL_WORD_SCALAR_UNKNOWN;
    }
  }
  if (!shell_flow_literal_scalar_catalog_has_target(view->literal_catalog, name,
                                                    width))
    return SHELL_WORD_SCALAR_UNKNOWN;
  struct shell_reached_name_row *row = NULL;
  for (unsigned j = 0; j < 2u; ++j) {
    struct shell_reached_name_row *candidate = view->named[j];
    if (candidate && candidate->name && candidate->width == width &&
        !memcmp(candidate->name, name, width)) {
      view->recent = j;
      row = candidate;
      break;
    }
  }
  if (!row) {
    uint32_t charge = 8u * flow->point_count;
    if (charge > *remaining) {
      *limited = true;
      return SHELL_WORD_SCALAR_UNKNOWN;
    }
    *remaining -= charge;
    view->recent ^= 1u;
    row = view->named[view->recent];
    if (!row) {
      row = calloc(1u, sizeof(*row));
      if (!row)
        return SHELL_WORD_SCALAR_UNKNOWN;
      view->named[view->recent] = row;
    }
    if (width > *remaining) {
      *limited = true;
      return SHELL_WORD_SCALAR_UNKNOWN;
    }
    *remaining -= (uint32_t)width;
    char *owned_name = malloc(width ? width : 1u);
    if (!owned_name)
      return SHELL_WORD_SCALAR_UNKNOWN;
    memcpy(owned_name, name, width);
    free(row->name);
    row->name = owned_name;
    row->width = width;
    shell_flow_literal_scalar_binding_scoped(
        dep, flow, commands, schedule, view->literal_catalog, name, width, NULL,
        row->documents, &row->unset, &row->set_opaque, &row->set_nonempty,
        &row->nullish, &row->set_empty, row->byte_counts);
  }
  if (shell_flow_owner_contains(&row->set_empty, owner)) {
    *value = "";
    *length = 0u;
    return SHELL_WORD_SCALAR_SET;
  }
  if (shell_flow_owner_contains(&row->nullish, owner))
    return SHELL_WORD_SCALAR_EMPTY_OR_UNSET;
  if (shell_flow_owner_contains(&row->unset, owner))
    return SHELL_WORD_SCALAR_UNSET;
  if (row->byte_counts[owner]) {
    *value = NULL;
    *length = row->byte_counts[owner];
    return SHELL_WORD_SCALAR_SET_BYTE_COUNT;
  }
  if (shell_flow_owner_contains(&row->set_nonempty, owner))
    return SHELL_WORD_SCALAR_SET_NONEMPTY;
  if (shell_flow_owner_contains(&row->set_opaque, owner))
    return SHELL_WORD_SCALAR_SET_OPAQUE;
  return shell_flow_literal_scalar_catalog_bytes(
             view->literal_catalog, row->documents[owner], value, length)
             ? SHELL_WORD_SCALAR_SET
             : SHELL_WORD_SCALAR_UNKNOWN;
}

typedef struct {
  const shell_dep_graph_t *dep;
  const shell_flow_graph_t *flow;
  const shell_flow_command_index_t *commands;
  const shell_flow_schedule_t *schedule;
  shell_reached_positional_arguments_t *view;
  shell_flow_positional_frame_t frame;
  uint8_t owner;
  uint32_t *remaining;
  bool *limited;
  char value[SHELL_REACHED_VECTOR_CAPACITY];
} reached_composition_t;

static shell_word_scalar_binding_t reached_replacement_named_lookup(
    uint8_t owner, const char *name, size_t width, const char **value,
    size_t *length, uint32_t *remaining, bool *limited, void *context) {
  reached_composition_t *c = context;
  return shell_reached_named_binding(c->dep, c->flow, c->commands, c->schedule,
                                     c->view, name, width, owner, value, length,
                                     remaining, limited);
}

static SHELL_NONNULL(1, 2, 3, 4, 7, 8, 9, 10, 11) bool reached_ifs_join(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, uint8_t owner,
    shell_flow_positional_frame_t frame,
    shell_reached_positional_arguments_t *view, char *scratch, size_t *written,
    uint32_t *remaining, bool *limited) {
  if (!frame.count) {
    *written = 0u;
    return true;
  }
  if (frame.count == UINT8_MAX)
    return false;
  reached_composition_t input = {.dep = dep,
                                 .flow = flow,
                                 .commands = commands,
                                 .schedule = schedule,
                                 .view = view};
  if (frame.count == 1u)
    return shell_reached_positional_join_selected_bound(
        dep, flow, schedule, view->frames, owner, frame, NULL, 0u, scratch,
        SHELL_REACHED_VECTOR_CAPACITY, written, remaining, limited,
        reached_replacement_named_lookup, &input);
  const char *separator;
  size_t length, width;
  shell_word_scalar_binding_t binding = shell_reached_named_binding(
      dep, flow, commands, schedule, view, "IFS", 3u, owner, &separator,
      &length, remaining, limited);
  if (binding == SHELL_WORD_SCALAR_UNSET) {
    separator = " ";
    width = 1u;
  } else if (binding != SHELL_WORD_SCALAR_SET ||
             !shell_word_positional_join_width(
                 separator, length, dep->entry_character_mode, &width))
    return false;
  return shell_reached_positional_join_selected_bound(
      dep, flow, schedule, view->frames, owner, frame, separator, width,
      scratch, SHELL_REACHED_VECTOR_CAPACITY, written, remaining, limited,
      reached_replacement_named_lookup, &input);
}

static shell_word_scalar_binding_t
reached_composed_name(const char *name, size_t width, const char **value,
                      size_t *length, void *context) {
  reached_composition_t *c = context;
  return shell_reached_named_binding(c->dep, c->flow, c->commands, c->schedule,
                                     c->view, name, width, c->owner, value,
                                     length, c->remaining, c->limited);
}

static shell_word_scalar_binding_t
reached_composed_positional(unsigned index, const char **value, size_t *length,
                            void *context) {
  reached_composition_t *c = context;
  *value = c->value;
  if (reached_positional_scalar_bytes(c->dep, c->frame, index, c->value, length,
                                      c->remaining, c->limited))
    return SHELL_WORD_SCALAR_SET;
  if (*c->limited)
    return SHELL_WORD_SCALAR_UNKNOWN;
  if (index == SHELL_WORD_POSITIONAL_JOINED_REQUEST) {
    return reached_ifs_join(c->dep, c->flow, c->commands, c->schedule, c->owner,
                            c->frame, c->view, c->value, length, c->remaining,
                            c->limited)
               ? SHELL_WORD_SCALAR_SET
               : SHELL_WORD_SCALAR_UNKNOWN;
  }
  if (!index)
    return SHELL_WORD_SCALAR_UNKNOWN;
  if (shell_flow_positional_maximum(c->frame) != UINT8_MAX &&
      index > shell_flow_positional_maximum(c->frame))
    return SHELL_WORD_SCALAR_UNSET;
  bool exact = false;
  if (c->frame.owner == SHELL_FLOW_NO_OWNER &&
      !shell_reached_positional_field_with_bindings_limited(
          c->dep, c->flow, c->schedule,
          c->view->frames_ready ? c->view->frames : NULL, c->owner, index,
          c->value, sizeof c->value, length, &exact, c->remaining,
          reached_replacement_named_lookup, c))
    *c->limited = true;
  if (exact)
    return SHELL_WORD_SCALAR_SET;
  if (!*c->limited && index > shell_flow_positional_minimum(c->frame) &&
      c->frame.owner == SHELL_FLOW_NO_OWNER) {
    if (!shell_reached_positional_scalar_with_bindings_limited(
            c->dep, c->flow, c->schedule,
            c->view->frames_ready ? c->view->frames : NULL, c->owner, index,
            c->value, sizeof c->value, length, &exact, c->remaining,
            reached_replacement_named_lookup, c))
      *c->limited = true;
    if (!*c->limited && exact && !*length) {
      *value = "";
      return SHELL_WORD_SCALAR_EMPTY_OR_UNSET;
    }
  }
  if (!*c->limited && index <= shell_flow_positional_minimum(c->frame) &&
      c->frame.owner == SHELL_FLOW_NO_OWNER) {
    if (!shell_reached_positional_field_extent_limited(
            c->dep, c->flow, c->schedule,
            c->view->frames_ready ? c->view->frames : NULL, c->owner, index,
            length, &exact, c->remaining, reached_replacement_named_lookup, c))
      *c->limited = true;
    if (exact) {
      *value = *length ? NULL : "";
      return *length ? SHELL_WORD_SCALAR_SET_BYTE_COUNT : SHELL_WORD_SCALAR_SET;
    }
    bool nonempty = false;
    if (!*c->limited && !shell_reached_positional_field_nonempty_limited(
                            c->dep, c->flow, c->schedule,
                            c->view->frames_ready ? c->view->frames : NULL,
                            c->owner, index, &nonempty, &exact, c->remaining,
                            reached_replacement_named_lookup, c))
      *c->limited = true;
    if (!*c->limited && exact && nonempty)
      return SHELL_WORD_SCALAR_SET_NONEMPTY;
  }
  return index <= shell_flow_positional_minimum(c->frame)
             ? SHELL_WORD_SCALAR_SET_OPAQUE
             : SHELL_WORD_SCALAR_UNKNOWN;
}

/* Source admission already isolated this word. A remaining unresolved
 * quote-containing argument may have a passive scalar composition; the
 * shared complete composer, not this cheap candidate check, certifies it. */
static SHELL_NONNULL(1) bool reached_composition_candidate(
    const shell_dep_cmd_t *cmd, unsigned token,
    const shell_dep_word_value_t *original) {
  return original && original->dynamic && !original->resolved &&
         !original->abstract_kind &&
         memchr(cmd->tokens[token], '"', cmd->token_lens[token]);
}

bool shell_reached_positional_prepare(
    const shell_dep_graph_t *dep, const shell_command_arguments_t *arguments,
    shell_reached_positional_arguments_t *out, uint32_t *remaining) {
  out->dep = dep;
  shell_flow_owner_set_t selected = {0};
  bool needs_positional = false;
  for (uint8_t owner = 0; owner < dep->node_count; ++owner) {
    const shell_dep_node_t *node = &dep->nodes[owner];
    if (node->type != SHELL_NODE_CMD || node->cmd.kind != SHELL_COMMAND_SIMPLE)
      continue;
    for (unsigned token = 1u; token < node->cmd.token_count; ++token) {
      unsigned index;
      shell_word_positional_slice_t slice;
      shell_word_positional_affix_t affix;
      unsigned repetitions;
      const char *name;
      size_t width;
      bool positional =
          shell_expand_positional_word(node->cmd.tokens[token],
                                       node->cmd.token_lens[token]) ==
              SHELL_POSITIONAL_WORD_VECTOR ||
          reached_positional_scalar(&node->cmd, token, &index) ||
          shell_word_quoted_positional_slice(
              node->cmd.tokens[token], node->cmd.token_lens[token], &slice) ||
          shell_word_positional_affixes(node->cmd.tokens[token],
                                        node->cmd.token_lens[token], &affix) ||
          shell_word_repeated_positional_vectors(node->cmd.tokens[token],
                                                 node->cmd.token_lens[token],
                                                 &repetitions);
      const shell_dep_word_value_t *value =
          shell_command_argument_value(node, arguments, token);
      bool composed = reached_composition_candidate(&node->cmd, token, value);
      unsigned bare_index;
      bool bare_position = shell_word_bare_positional_reference(
          node->cmd.tokens[token], node->cmd.token_lens[token], &bare_index);
      positional |= bare_position ||
                    shell_word_special_reference(node->cmd.tokens[token],
                                                 node->cmd.token_lens[token],
                                                 "@*", false);
      bool bare = shell_word_bare_named_parameter(node->cmd.tokens[token],
                                                  node->cmd.token_lens[token],
                                                  &name, &width) &&
                  shell_builtin_plain_scalar_name(name, width);
      if (!positional && !composed && !bare &&
          !shell_word_quoted_named_parameter(node->cmd.tokens[token],
                                             node->cmd.token_lens[token], &name,
                                             &width))
        continue;
      if (!value || (!value->resolved && !value->abstract_kind)) {
        shell_flow_owner_insert(&selected, owner);
        needs_positional |= positional || composed;
      }
    }
  }
  if (shell_flow_owner_next(&selected, 0u) == SHELL_FLOW_NO_OWNER)
    return true;
  shell_flow_graph_t flow;
  shell_flow_point_set_t reached;
  shell_flow_schedule_t schedule;
  if (!shell_flow_graph_build(dep, &flow))
    return true;
  uint32_t charge = 5u * flow.point_count + dep->node_count;
  if (charge > *remaining)
    return false;
  *remaining -= charge;
  shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_schedule_build(&flow, &reached, &schedule);
  bool limited = false, commands_ready = false;
  shell_flow_command_index_t commands;
  if (needs_positional) {
    shell_flow_command_index_build(&flow, &reached, &commands);
    commands_ready = true;
    reached_composition_t input = {.dep = dep,
                                   .flow = &flow,
                                   .commands = &commands,
                                   .schedule = &schedule,
                                   .view = out};
    if (!shell_reached_positional_frames_bound_limited(
            dep, &flow, &schedule, out->frames, remaining,
            reached_replacement_named_lookup, &input))
      return false;
    out->frames_ready = true;
  } else
    for (unsigned owner = 0; owner < dep->node_count; ++owner)
      out->frames[owner] =
          (shell_flow_positional_frame_t){.owner = SHELL_FLOW_NO_OWNER,
                                          .skipped = 0u,
                                          .count = UINT8_MAX,
                                          .maximum = UINT8_MAX};
  if (!schedule.acyclic)
    return true;
  out->ready = true;
  for (uint8_t owner = shell_flow_owner_next(&selected, 0u);
       owner != SHELL_FLOW_NO_OWNER;
       owner = shell_flow_owner_next(&selected, (uint8_t)(owner + 1u))) {
    shell_flow_positional_frame_t frame = out->frames[owner];
    if (!commands_ready) {
      shell_flow_command_index_build(&flow, &reached, &commands);
      commands_ready = true;
    }
    reached_composition_t vector_input = {.dep = dep,
                                          .flow = &flow,
                                          .commands = &commands,
                                          .schedule = &schedule,
                                          .view = out};
    const shell_dep_node_t *node = &dep->nodes[owner];
    const shell_dep_cmd_t *cmd = &node->cmd;
    for (unsigned token = 1u; token < cmd->token_count; ++token) {
      const shell_dep_word_value_t *base =
          shell_command_argument_value(node, arguments, token);
      if (base && (base->resolved || base->abstract_kind))
        continue;
      if (shell_word_special_reference(cmd->tokens[token],
                                       cmd->token_lens[token], "@*", false)) {
        const shell_dep_word_value_t *value =
            shell_reached_split_frame_materialize(
                dep, &flow, &schedule, out->frames, owner, frame, &out->cache,
                remaining, &limited, reached_replacement_named_lookup,
                &vector_input);
        if (value)
          (void)shell_reached_argument_record(&out->cache, out->scalars, owner,
                                              token, value);
        if (limited)
          return false;
        continue;
      }
      unsigned bare_index;
      if (shell_word_bare_positional_reference(
              cmd->tokens[token], cmd->token_lens[token], &bare_index)) {
        reached_composition_t input = vector_input;
        input.frame = frame;
        input.owner = owner;
        input.remaining = remaining;
        input.limited = &limited;
        const char *bytes = NULL;
        size_t length = 0u;
        shell_word_scalar_binding_t binding =
            reached_composed_positional(bare_index, &bytes, &length, &input);
        const shell_dep_word_value_t *value =
            shell_reached_split_bound_scalar_materialize(
                owner, binding, bytes, length, dep->entry_character_mode,
                reached_replacement_named_lookup, &input, &out->cache,
                remaining, &limited);
        if (value)
          (void)shell_reached_argument_record(&out->cache, out->scalars, owner,
                                              token, value);
        if (limited)
          return false;
        continue;
      }
      const char *bare_name;
      size_t bare_width;
      if (shell_word_bare_named_parameter(cmd->tokens[token],
                                          cmd->token_lens[token], &bare_name,
                                          &bare_width) &&
          shell_builtin_plain_scalar_name(bare_name, bare_width)) {
        const shell_dep_word_value_t *value =
            shell_reached_split_named_materialize(
                owner, bare_name, bare_width, dep->entry_character_mode,
                reached_replacement_named_lookup, &vector_input, &out->cache,
                remaining, &limited);
        if (value)
          (void)shell_reached_argument_record(&out->cache, out->scalars, owner,
                                              token, value);
        if (limited)
          return false;
        continue;
      }
      if (shell_expand_positional_word(cmd->tokens[token],
                                       cmd->token_lens[token]) ==
          SHELL_POSITIONAL_WORD_VECTOR) {
        if (frame.count != UINT8_MAX && !out->values[owner])
          out->values[owner] = shell_reached_selected_vector_materialize_bound(
              dep, &flow, &schedule, out->frames, owner, frame, &out->cache,
              remaining, &limited, reached_replacement_named_lookup,
              &vector_input);
      } else {
        shell_word_positional_slice_t slice;
        if (shell_word_quoted_positional_slice(
                cmd->tokens[token], cmd->token_lens[token], &slice)) {
          {
            shell_flow_positional_frame_t selected = frame;
            const shell_dep_word_value_t *value = NULL;
            if (shell_reached_positional_slice_frame(&selected, slice)) {
              if (slice.joined) {
                if (!commands_ready) {
                  shell_flow_command_index_build(&flow, &reached, &commands);
                  commands_ready = true;
                }
                char scratch[SHELL_REACHED_VECTOR_CAPACITY];
                size_t written;
                if (reached_ifs_join(dep, &flow, &commands, &schedule, owner,
                                     selected, out, scratch, &written,
                                     remaining, &limited))
                  value = reached_scalar_materialize(
                      &out->cache, scratch, written, remaining, &limited);
              } else
                value = shell_reached_selected_vector_materialize_bound(
                    dep, &flow, &schedule, out->frames, owner, selected,
                    &out->cache, remaining, &limited,
                    reached_replacement_named_lookup, &vector_input);
            }
            if (value)
              (void)shell_reached_argument_record(&out->cache, out->scalars,
                                                  owner, token, value);
          }
          if (limited)
            return false;
          continue;
        }
        unsigned repetitions;
        if (shell_word_repeated_positional_vectors(
                cmd->tokens[token], cmd->token_lens[token], &repetitions)) {
          if (frame.count != UINT8_MAX) {
            const shell_dep_word_value_t *base = out->values[owner];
            if (!base) {
              base = shell_reached_selected_vector_materialize_bound(
                  dep, &flow, &schedule, out->frames, owner, frame, &out->cache,
                  remaining, &limited, reached_replacement_named_lookup,
                  &vector_input);
              if (base)
                out->values[owner] = base;
            }
            const shell_dep_word_value_t *value =
                shell_reached_repeated_value_materialize(
                    base, repetitions, &out->cache, remaining, &limited);
            if (value)
              (void)shell_reached_argument_record(&out->cache, out->scalars,
                                                  owner, token, value);
          }
          if (limited)
            return false;
          continue;
        }
        shell_word_positional_affix_t affix;
        if (shell_word_positional_affixes(cmd->tokens[token],
                                          cmd->token_lens[token], &affix)) {
          if (frame.count != UINT8_MAX) {
            const shell_dep_word_value_t *base = out->values[owner];
            if (!base) {
              base = shell_reached_selected_vector_materialize_bound(
                  dep, &flow, &schedule, out->frames, owner, frame, &out->cache,
                  remaining, &limited, reached_replacement_named_lookup,
                  &vector_input);
              if (base)
                out->values[owner] = base;
            }
            const shell_dep_word_value_t *value =
                shell_reached_affixed_value_materialize(
                    base, &affix, &out->cache, remaining, &limited);
            if (value)
              (void)shell_reached_argument_record(&out->cache, out->scalars,
                                                  owner, token, value);
          }
          if (limited)
            return false;
          continue;
        }
        unsigned index;
        char scratch[SHELL_REACHED_VECTOR_CAPACITY];
        size_t written;
        bool positional = reached_positional_scalar(cmd, token, &index);
        const char *actual = scratch;
        bool exact = positional && reached_positional_scalar_bytes(
                                       dep, frame, index, scratch, &written,
                                       remaining, &limited);
        if (!exact && !limited && positional && index &&
            index != SHELL_WORD_POSITIONAL_JOINED_REQUEST &&
            shell_flow_positional_maximum(frame) != UINT8_MAX &&
            index > shell_flow_positional_maximum(frame)) {
          /* This is an actual launch argv, not attempted expansion. Its
           * single quoted field is empty if the absent read completed. */
          actual = "";
          written = 0u;
          exact = true;
        }
        if (!exact && !limited && positional && index &&
            index != SHELL_WORD_POSITIONAL_JOINED_REQUEST &&
            frame.owner == SHELL_FLOW_NO_OWNER) {
          if (!commands_ready) {
            shell_flow_command_index_build(&flow, &reached, &commands);
            commands_ready = true;
          }
          reached_composition_t input = {.dep = dep,
                                         .flow = &flow,
                                         .commands = &commands,
                                         .schedule = &schedule,
                                         .view = out};
          if (!shell_reached_positional_scalar_with_bindings_limited(
                  dep, &flow, &schedule, out->frames, owner, index, scratch,
                  sizeof scratch, &written, &exact, remaining,
                  reached_replacement_named_lookup, &input))
            return false;
        }
        const char *name;
        size_t name_length;
        bool named = !positional &&
                     shell_word_quoted_named_parameter(cmd->tokens[token],
                                                       cmd->token_lens[token],
                                                       &name, &name_length);
        bool joined = !exact && positional &&
                      index == SHELL_WORD_POSITIONAL_JOINED_REQUEST &&
                      frame.count != UINT8_MAX;
        if ((named || joined) && !limited) {
          if (!commands_ready) {
            shell_flow_command_index_build(&flow, &reached, &commands);
            commands_ready = true;
          }
          if (joined)
            exact =
                reached_ifs_join(dep, &flow, &commands, &schedule, owner, frame,
                                 out, scratch, &written, remaining, &limited);
          else {
            shell_word_scalar_binding_t binding = shell_reached_named_binding(
                dep, &flow, &commands, &schedule, out, name, name_length, owner,
                &actual, &written, remaining, &limited);
            exact = binding == SHELL_WORD_SCALAR_SET;
            if (binding == SHELL_WORD_SCALAR_UNSET ||
                binding == SHELL_WORD_SCALAR_EMPTY_OR_UNSET) {
              actual = "";
              written = 0u;
              exact = true;
            }
          }
        }
        if (!exact && !limited && !positional && !named &&
            reached_composition_candidate(cmd, token, base)) {
          if (!commands_ready) {
            shell_flow_command_index_build(&flow, &reached, &commands);
            commands_ready = true;
          }
          reached_composition_t composition;
          composition.dep = dep;
          composition.flow = &flow;
          composition.commands = &commands;
          composition.schedule = &schedule;
          composition.view = out;
          composition.frame = frame;
          composition.owner = owner;
          composition.remaining = remaining;
          composition.limited = &limited;
          actual = scratch;
          exact = shell_word_write_completed_positional_value(
              cmd->tokens[token], cmd->token_lens[token], reached_composed_name,
              reached_composed_positional, &composition,
              dep->entry_character_mode, scratch, sizeof scratch, &written);
        }
        if (exact) {
          const shell_dep_word_value_t *value = reached_scalar_materialize(
              &out->cache, actual, written, remaining, &limited);
          if (value)
            (void)shell_reached_argument_record(&out->cache, out->scalars,
                                                owner, token, value);
        }
      }
      if (limited)
        return false;
    }
  }
  return true;
}

const shell_dep_word_value_t *
shell_reached_positional_lookup(const shell_dep_node_t *node, uint32_t token,
                                void *context) {
  const shell_reached_positional_arguments_t *view = context;
  if (!view->ready || !token)
    return NULL;
  size_t owner = (size_t)(node - view->dep->nodes);
  if (shell_expand_positional_word(node->cmd.tokens[token],
                                   node->cmd.token_lens[token]) ==
      SHELL_POSITIONAL_WORD_VECTOR)
    return view->values[owner];
  return shell_reached_argument_lookup(view->scalars, (uint8_t)owner, token);
}

void shell_reached_positional_destroy(
    shell_reached_positional_arguments_t *view) {
  shell_reached_argument_map_clear(&view->cache, view->scalars);
  for (unsigned j = 0; j < 2u; ++j) {
    if (view->named[j])
      free(view->named[j]->name);
    free(view->named[j]);
  }
  if (view->literal_catalog) {
    shell_flow_literal_scalar_catalog_destroy(view->literal_catalog);
    free(view->literal_catalog);
  }
  shell_reached_vector_destroy(&view->cache);
}

typedef struct {
  const char *bytes;
  size_t length, at;
  bool same;
} positional_field_comparison_t;

static bool positional_field_byte(unsigned char byte, size_t offset,
                                  void *context) {
  (void)offset;
  positional_field_comparison_t *comparison = context;
  if (comparison->at == comparison->length ||
      (unsigned char)comparison->bytes[comparison->at] != byte) {
    comparison->same = false;
    return false;
  }
  ++comparison->at;
  return true;
}

/* Exact bytes, common byte extents and other caller-supplied projections
 * share the same source traversal and unanimous merge operation. */
static bool flow_positional_offer(bool *candidate, size_t *extent,
                                  char *destination, size_t capacity,
                                  const char *actual, size_t width,
                                  bool measure,
                                  shell_reached_positional_project_fn project,
                                  void *context) {
  if (project) {
    if (!project(actual, width, &width, context))
      return false;
  } else if (width > capacity)
    return false;
  if (!*candidate) {
    if (!project && !measure && width && actual != destination)
      memcpy(destination, actual, width);
    *extent = width;
    *candidate = true;
    return true;
  }
  return *extent == width &&
         (project || measure || !width || !memcmp(destination, actual, width));
}

/* Nested composed replacement queries are demand-only and share a single
 * visit budget. The depth cap bounds transient stack space even when a
 * source occurrence was lowered at more than one status port. */
static bool flow_positional_field_impl(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_positional_frame_t *frames, uint8_t owner, unsigned index,
    char *destination, size_t capacity, size_t *written, bool *known,
    uint32_t *remaining, unsigned depth, bool measure,
    shell_reached_positional_named_lookup_fn lookup, void *lookup_context,
    shell_reached_positional_project_fn project, void *project_context,
    bool completed);

/* Selected joined replacement data uses the IFS binding at that input
 * occurrence, not at a later consumer. Copy the separator before any
 * nested demand may evict a named catalog row. */
static bool flow_selected_replacement_join_mode(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_positional_frame_t *frames, uint8_t owner,
    shell_flow_positional_frame_t span, char *out, size_t capacity,
    size_t *written, uint32_t *remaining, unsigned depth, bool measure,
    shell_reached_positional_named_lookup_fn lookup, void *lookup_context,
    bool *limited, bool space_join) {
  if (span.count == UINT8_MAX)
    return false;
  char separator[4] = {' '};
  size_t separator_width = 0u;
  if (span.count > 1u && space_join)
    separator_width = 1u;
  else if (span.count > 1u) {
    if (!lookup)
      return false;
    const char *ifs;
    size_t length;
    shell_word_scalar_binding_t binding = lookup(
        owner, "IFS", 3u, &ifs, &length, remaining, limited, lookup_context);
    if (*limited)
      return false;
    if (binding == SHELL_WORD_SCALAR_UNSET)
      separator_width = 1u;
    else if (binding == SHELL_WORD_SCALAR_SET &&
             shell_word_positional_join_width(
                 ifs, length, dep->entry_character_mode, &separator_width)) {
      if (separator_width)
        memcpy(separator, ifs, separator_width);
    } else
      return false;
  }
  size_t used = 0u;
  for (unsigned index = 1u; index <= span.count; ++index) {
    if (index > 1u && separator_width) {
      if (separator_width > capacity - used)
        return false;
      memcpy(out + used, separator, separator_width);
      used += separator_width;
    }
    bool known;
    size_t width;
    if (!flow_positional_field_impl(
            dep, flow, schedule, frames, owner, span.skipped + index,
            out + used, capacity - used, &width, &known, remaining, depth + 1u,
            measure, lookup, lookup_context, NULL, NULL, false)) {
      *limited = true;
      return false;
    }
    if (!known)
      return false;
    used += width;
  }
  *written = used;
  return true;
}

static bool flow_selected_replacement_join(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_positional_frame_t *frames, uint8_t owner,
    shell_flow_positional_frame_t span, char *out, size_t capacity,
    size_t *written, uint32_t *remaining, unsigned depth, bool measure,
    shell_reached_positional_named_lookup_fn lookup, void *lookup_context,
    bool *limited) {
  return flow_selected_replacement_join_mode(
      dep, flow, schedule, frames, owner, span, out, capacity, written,
      remaining, depth, measure, lookup, lookup_context, limited, false);
}

typedef struct {
  const shell_dep_graph_t *dep;
  const shell_flow_graph_t *flow;
  const shell_flow_schedule_t *schedule;
  const shell_flow_positional_frame_t *frames;
  shell_flow_positional_frame_t frame;
  uint32_t *remaining;
  uint8_t owner;
  unsigned depth;
  shell_reached_positional_named_lookup_fn lookup;
  void *lookup_context;
  bool limited, measure;
  char value[SHELL_REACHED_VECTOR_CAPACITY];
} selected_replacement_composition_t;

static shell_word_scalar_binding_t
selected_replacement_named(const char *name, size_t width, const char **value,
                           size_t *length, void *context) {
  selected_replacement_composition_t *c = context;
  return c->lookup ? c->lookup(c->owner, name, width, value, length,
                               c->remaining, &c->limited, c->lookup_context)
                   : SHELL_WORD_SCALAR_UNKNOWN;
}

static shell_word_scalar_binding_t
selected_replacement_position(unsigned index, const char **value,
                              size_t *length, void *context) {
  selected_replacement_composition_t *c = context;
  *value = c->value;
  if (reached_positional_scalar_bytes(c->dep, c->frame, index, c->value, length,
                                      c->remaining, &c->limited))
    return SHELL_WORD_SCALAR_SET;
  if ((index == SHELL_WORD_POSITIONAL_JOINED_REQUEST ||
       index == SHELL_WORD_POSITIONAL_ASSIGNMENT_AT_REQUEST) &&
      !c->limited) {
    bool space_join = index == SHELL_WORD_POSITIONAL_ASSIGNMENT_AT_REQUEST;
    shell_flow_positional_frame_t span = {.owner = SHELL_FLOW_NO_OWNER,
                                          .count = c->frame.count};
    if (flow_selected_replacement_join_mode(
            c->dep, c->flow, c->schedule, c->frames, c->owner, span, c->value,
            sizeof c->value, length, c->remaining, c->depth, false, c->lookup,
            c->lookup_context, &c->limited, space_join))
      return SHELL_WORD_SCALAR_SET;
    if (c->measure && !c->limited &&
        flow_selected_replacement_join_mode(
            c->dep, c->flow, c->schedule, c->frames, c->owner, span, c->value,
            sizeof c->value, length, c->remaining, c->depth, true, c->lookup,
            c->lookup_context, &c->limited, space_join)) {
      *value = *length ? NULL : "";
      return *length ? SHELL_WORD_SCALAR_SET_BYTE_COUNT : SHELL_WORD_SCALAR_SET;
    }
    return SHELL_WORD_SCALAR_UNKNOWN;
  }
  if (index && index != SHELL_WORD_POSITIONAL_JOINED_REQUEST && !c->limited &&
      (c->frame.count == UINT8_MAX || index <= c->frame.count)) {
    bool known;
    if (!flow_positional_field_impl(
            c->dep, c->flow, c->schedule, c->frames, c->owner, index, c->value,
            sizeof c->value, length, &known, c->remaining, c->depth + 1u, false,
            c->lookup, c->lookup_context, NULL, NULL, false))
      c->limited = true;
    else if (known)
      return SHELL_WORD_SCALAR_SET;
    /* A common nonempty extent can establish a literal alternate even
     * for an exact-value request. Plain reads still require actual bytes. */
    if (!c->limited) {
      if (!flow_positional_field_impl(
              c->dep, c->flow, c->schedule, c->frames, c->owner, index,
              c->value, sizeof c->value, length, &known, c->remaining,
              c->depth + 1u, true, c->lookup, c->lookup_context, NULL, NULL,
              false))
        c->limited = true;
      else if (known) {
        *value = *length ? NULL : "";
        return *length ? SHELL_WORD_SCALAR_SET_BYTE_COUNT
                       : SHELL_WORD_SCALAR_SET;
      }
      bool nonempty;
      if (!c->limited &&
          !shell_reached_positional_field_nonempty_limited(
              c->dep, c->flow, c->schedule, c->frames, c->owner, index,
              &nonempty, &known, c->remaining, c->lookup, c->lookup_context))
        c->limited = true;
      if (!c->limited && known && nonempty)
        return SHELL_WORD_SCALAR_SET_NONEMPTY;
    }
  }
  if (index && index != SHELL_WORD_POSITIONAL_JOINED_REQUEST &&
      shell_flow_positional_maximum(c->frame) != UINT8_MAX &&
      index > shell_flow_positional_maximum(c->frame))
    return SHELL_WORD_SCALAR_UNSET;
  if (!c->limited && index && index != SHELL_WORD_POSITIONAL_JOINED_REQUEST &&
      index > shell_flow_positional_minimum(c->frame)) {
    bool known;
    if (!flow_positional_field_impl(
            c->dep, c->flow, c->schedule, c->frames, c->owner, index, c->value,
            sizeof c->value, length, &known, c->remaining, c->depth + 1u, false,
            c->lookup, c->lookup_context, NULL, NULL, true))
      c->limited = true;
    else if (known && !*length) {
      *value = "";
      return SHELL_WORD_SCALAR_EMPTY_OR_UNSET;
    }
  }
  if (index && index != SHELL_WORD_POSITIONAL_JOINED_REQUEST &&
      index <= shell_flow_positional_minimum(c->frame))
    return SHELL_WORD_SCALAR_SET_OPAQUE;
  return SHELL_WORD_SCALAR_UNKNOWN;
}

static const shell_dep_word_value_t *flow_split_positional_input(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_positional_frame_t *frames, uint8_t owner, unsigned index,
    unsigned depth, shell_flow_positional_frame_t frame,
    shell_reached_positional_named_lookup_fn lookup, void *context,
    shell_reached_vector_cache_t *cache, uint32_t *remaining, bool *limited) {
  selected_replacement_composition_t input = {.dep = dep,
                                              .flow = flow,
                                              .schedule = schedule,
                                              .frames = frames,
                                              .frame = frame,
                                              .owner = owner,
                                              .depth = depth,
                                              .remaining = remaining,
                                              .lookup = lookup,
                                              .lookup_context = context};
  const char *bytes = NULL;
  size_t length = 0u;
  shell_word_scalar_binding_t binding =
      selected_replacement_position(index, &bytes, &length, &input);
  *limited |= input.limited;
  return shell_reached_split_bound_scalar_materialize(
      owner, binding, bytes, length, dep->entry_character_mode, lookup, context,
      cache, remaining, limited);
}

static bool flow_positional_field_impl(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_positional_frame_t *frames, uint8_t owner, unsigned index,
    char *destination, size_t capacity, size_t *written, bool *known,
    uint32_t *remaining, unsigned depth, bool measure,
    shell_reached_positional_named_lookup_fn lookup, void *lookup_context,
    shell_reached_positional_project_fn project, void *project_context,
    bool completed) {
  *known = false;
  *written = 0u;
  if (depth >= 8u || !schedule->acyclic || !index ||
      index > SHELL_DEP_MAX_TOKENS)
    return true;
  uint32_t base_charge = 3u * flow->point_count;
  if (base_charge > *remaining)
    return false;
  *remaining -= base_charge;
  _Static_assert(SHELL_DEP_MAX_TOKENS < 64u,
                 "one demand mask covers the bounded positional indices");
  const uint64_t valid = (UINT64_C(1) << SHELL_DEP_MAX_TOKENS) - 1u;
  uint64_t demand[SHELL_FLOW_MAX_POINTS] = {0};
  /* A scalar read in a successful replacement may be empty because its
   * selected input position was absent, unlike an actual vector slot. */
  uint64_t empty_ok[SHELL_FLOW_MAX_POINTS] = {0};
  shell_flow_positional_frame_t owned_frames[SHELL_DEP_MAX_NODES];
  bool candidate = false, observed = false;
  size_t extent = 0u;
  for (uint16_t j = schedule->order.count; j; --j) {
    uint16_t at = schedule->order.points[j - 1u];
    const shell_flow_point_t *point = &flow->points[at];
    uint64_t needed = 0u, required = 0u;
    for (uint8_t e = 0; e < point->successor_count; ++e) {
      uint16_t successor = point->successor[e];
      needed |= demand[successor];
      required |= demand[successor] & ~empty_ok[successor];
    }
    uint64_t optional = needed & ~required;
    const shell_dep_cmd_t *cmd =
        point->owner < dep->node_count &&
                dep->nodes[point->owner].type == SHELL_NODE_CMD
            ? &dep->nodes[point->owner].cmd
            : NULL;
    if (needed) {
      unsigned shift, first;
      bool shifting = cmd && shell_dep_literal_positional_shift(cmd, &shift);
      switch (point->kind) {
      case SHELL_FLOW_INVOKE: {
        unsigned fixed, vectors, slices;
        if (!flow_positional_invocation_preserves(cmd, shifting) &&
            !(cmd &&
              shell_dep_positional_set_shape(cmd, &fixed, &vectors, &slices)))
          return true;
        break;
      }
      case SHELL_FLOW_RETURN_FAILURE: {
        unsigned fixed, vectors, slices;
        /* No selected replacement on a failed raw return. An opaque
         * failed request must not be used as if it preserved all bytes. */
        if (cmd &&
            shell_dep_positional_set_shape(cmd, &fixed, &vectors, &slices))
          return true;
        break;
      }
      case SHELL_FLOW_RETURN_SUCCESS:
        if (shifting) {
          if (shift >= SHELL_DEP_MAX_TOKENS || (needed & ~(valid >> shift)))
            return true;
          needed <<= shift;
          optional <<= shift;
        } else if (cmd && flow_positional_mutator(cmd)) {
          for (unsigned t = cmd->effective_command_token + 1u;
               t < cmd->token_count; ++t) {
            uint64_t cost = (uint64_t)cmd->token_lens[t] + 1u;
            if (cost > *remaining)
              return false;
            *remaining -= (uint32_t)cost;
          }
          unsigned vectors = 0u, slices = 0u;
          if (!shell_dep_literal_positional_set(cmd, &first)) {
            unsigned fixed;
            if (!shell_dep_positional_set_shape(cmd, &fixed, &vectors, &slices))
              return true;
            /* Exact selected literal fields do not depend on other
             * independently single-field opaque replacement arguments. */
            first = cmd->effective_command_token + 2u;
          }
          if ((vectors || slices) && !frames) {
            if (!shell_flow_positional_frames_limited(dep, flow, schedule,
                                                      owned_frames, remaining))
              return false;
            frames = owned_frames;
          }
          unsigned prior_count =
              (vectors || slices) ? frames[point->owner].count : 0u;
          uint64_t forwarded = 0u, forwarded_required = 0u;
          while (needed) {
            unsigned selected = shell_ctz64(needed);
            bool may_be_absent = (optional & (UINT64_C(1) << selected)) != 0u;
            needed &= needed - 1u;
            unsigned token = first;
            if (vectors || slices) {
              for (; token < cmd->token_count; ++token) {
                if (!*remaining)
                  return false;
                --*remaining;
                /* An actual split at this original setter may supply
                 * several or zero fields. Resolve at that input owner,
                 * never using the later observer's IFS or named value. */
                if (shell_word_bare_split_reference(cmd->tokens[token],
                                                    cmd->token_lens[token])) {
                  const char *name;
                  size_t width;
                  unsigned source_index;
                  if (!lookup)
                    return true;
                  shell_reached_vector_cache_t cache = {0};
                  bool limited = false;
                  const shell_dep_word_value_t *value = NULL;
                  if (shell_word_bare_plain_scalar_parameter(
                          cmd->tokens[token], cmd->token_lens[token], &name,
                          &width))
                    value = shell_reached_split_named_materialize(
                        point->owner, name, width, dep->entry_character_mode,
                        lookup, lookup_context, &cache, remaining, &limited);
                  else if (shell_word_bare_positional_reference(
                               cmd->tokens[token], cmd->token_lens[token],
                               &source_index)) {
                    if (!frames) {
                      if (!shell_flow_positional_frames_limited(
                              dep, flow, schedule, owned_frames, remaining))
                        return false;
                      frames = owned_frames;
                    }
                    value = flow_split_positional_input(
                        dep, flow, schedule, frames, point->owner, source_index,
                        depth, frames[point->owner], lookup, lookup_context,
                        &cache, remaining, &limited);
                  } else if (shell_word_special_reference(
                                 cmd->tokens[token], cmd->token_lens[token],
                                 "@*", false)) {
                    if (!frames) {
                      if (!shell_flow_positional_frames_limited(
                              dep, flow, schedule, owned_frames, remaining))
                        return false;
                      frames = owned_frames;
                    }
                    value = flow_split_frame_depth(
                        dep, flow, schedule, frames, point->owner,
                        frames[point->owner], &cache, remaining, &limited,
                        lookup, lookup_context, depth);
                  }
                  if (!value) {
                    shell_reached_vector_destroy(&cache);
                    return !limited;
                  }
                  if (selected < value->count) {
                    shell_netstring_iter_t iter;
                    shell_netstring_view_t field;
                    bool ok = shell_netstring_iter_init(&iter, value->netargv,
                                                        value->length) ==
                              SHELL_NETSTRING_OK;
                    for (unsigned j = 0; ok && j <= selected; ++j)
                      ok = shell_netstring_iter_next(&iter, &field) ==
                           SHELL_NETSTRING_OK;
                    bool accepted =
                        ok &&
                        flow_positional_offer(
                            &candidate, &extent, destination, capacity,
                            (const char *)field.payload, field.payload_length,
                            measure, project, project_context);
                    shell_reached_vector_destroy(&cache);
                    if (!accepted)
                      return true;
                    token = cmd->token_count + 1u;
                    break;
                  }
                  selected -= (unsigned)value->count;
                  shell_reached_vector_destroy(&cache);
                  continue;
                }
                bool list = shell_expand_positional_word(
                                cmd->tokens[token], cmd->token_lens[token]) ==
                            SHELL_POSITIONAL_WORD_VECTOR;
                shell_word_positional_affix_t affix;
                bool affixed = shell_word_positional_affixes(
                    cmd->tokens[token], cmd->token_lens[token], &affix);
                if (affixed && prior_count == UINT8_MAX) {
                  unsigned lower =
                      shell_flow_positional_minimum(frames[point->owner]);
                  /* A suffix belongs only to the actual last field. Do not
                   * attach it to a coordinate that may have later fields. */
                  if (selected >= lower || (!selected && affix.prefix_length) ||
                      (selected + 1u == lower && affix.suffix_length))
                    return true;
                  forwarded |= UINT64_C(1) << selected;
                  forwarded_required |= UINT64_C(1) << selected;
                  token = cmd->token_count + 1u;
                  break;
                }
                unsigned repetitions;
                bool repeated = shell_word_repeated_positional_vectors(
                    cmd->tokens[token], cmd->token_lens[token], &repetitions);
                if (repeated && prior_count == UINT8_MAX) {
                  unsigned lower =
                      shell_flow_positional_minimum(frames[point->owner]);
                  /* Before the last field of the shortest admissible list,
                   * no concatenation boundary can affect the actual bytes. */
                  if (!lower || selected >= lower - 1u)
                    return true;
                  forwarded |= UINT64_C(1) << selected;
                  forwarded_required |= UINT64_C(1) << selected;
                  token = cmd->token_count + 1u;
                  break;
                }
                shell_word_positional_slice_t request;
                bool sliced =
                    shell_word_quoted_positional_slice(
                        cmd->tokens[token], cmd->token_lens[token], &request) &&
                    !request.joined;
                shell_flow_positional_frame_t span = {
                    .owner = SHELL_FLOW_NO_OWNER,
                    .skipped = 0u,
                    .count = (uint8_t)prior_count,
                    .minimum = frames ? frames[point->owner].minimum : 0u,
                    .maximum =
                        frames ? frames[point->owner].maximum : UINT8_MAX};
                if (sliced &&
                    !shell_reached_positional_slice_frame(&span, request)) {
                  /* An admitted positive slice has stable source ordinals.
                   * Its suffix may vary, but a guaranteed selected field
                   * can be forwarded without claiming a complete span. */
                  unsigned lower =
                      shell_flow_positional_minimum(frames[point->owner]);
                  if (request.negative ||
                      selected >= flow_positive_slice_count(lower, request))
                    return true;
                  size_t source = request.offset - 1u + selected;
                  if (source >= SHELL_DEP_MAX_TOKENS)
                    return true;
                  forwarded |= UINT64_C(1) << source;
                  forwarded_required |= UINT64_C(1) << source;
                  token = cmd->token_count + 1u;
                  break;
                }
                if (list && prior_count == UINT8_MAX) {
                  /* The selected ordinal is invariant over all admissible
                   * counts if it belongs to the guaranteed input prefix. */
                  if (selected >=
                      shell_flow_positional_minimum(frames[point->owner]))
                    return true;
                  forwarded |= UINT64_C(1) << selected;
                  forwarded_required |= UINT64_C(1) << selected;
                  token = cmd->token_count + 1u;
                  break;
                }
                unsigned contribution =
                    repeated
                        ? (prior_count ? 1u + repetitions * (prior_count - 1u)
                                       : 0u)
                    : (list || sliced)       ? span.count
                    : affixed && prior_count ? prior_count
                                             : 1u;
                if (selected < contribution) {
                  if (repeated) {
                    unsigned stride = prior_count - 1u;
                    if (stride && (!selected || selected == contribution - 1u ||
                                   selected % stride)) {
                      unsigned source = selected == contribution - 1u
                                            ? stride
                                            : selected % stride;
                      forwarded |= UINT64_C(1) << source;
                      forwarded_required |= UINT64_C(1) << source;
                    } else {
                      shell_flow_positional_frame_t prior =
                          frames[point->owner];

                      char actual[SHELL_REACHED_VECTOR_CAPACITY],
                          field[SHELL_REACHED_VECTOR_CAPACITY];
                      size_t width = 0u;
                      unsigned copies = stride ? 2u : repetitions;
                      for (unsigned j = 0; j < copies; ++j) {
                        size_t length;
                        bool limited = false;
                        unsigned source = stride && !j ? prior_count : 1u;
                        if (prior.owner != SHELL_FLOW_NO_OWNER) {
                          if (!reached_positional_scalar_bytes(
                                  dep, prior, source, field, &length, remaining,
                                  &limited)) {
                            if (limited)
                              return false;
                            return true;
                          }
                        } else {
                          bool known;
                          if (!flow_positional_field_impl(
                                  dep, flow, schedule, frames, point->owner,
                                  source, field, sizeof field, &length, &known,
                                  remaining, depth + 1u, measure, lookup,
                                  lookup_context, NULL, NULL, false))
                            return false;
                          if (!known)
                            return true;
                        }
                        if (length > sizeof actual - width)
                          return true;
                        if (!measure)
                          memcpy(actual + width, field, length);
                        width += length;
                      }
                      if (!flow_positional_offer(
                              &candidate, &extent, destination, capacity,
                              actual, width, measure, project, project_context))
                        return true;
                    }
                    token = cmd->token_count + 1u;
                  } else if (affixed) {
                    size_t prefix = selected == 0u ? affix.prefix_length : 0u;
                    size_t suffix =
                        (!prior_count || selected + 1u == prior_count)
                            ? affix.suffix_length
                            : 0u;
                    if (prior_count && !prefix && !suffix) {
                      forwarded |= UINT64_C(1) << selected;
                      forwarded_required |= UINT64_C(1) << selected;
                    } else {
                      char actual[SHELL_REACHED_VECTOR_CAPACITY];
                      size_t width = 0u;
                      if (prefix + suffix > sizeof actual)
                        return true;
                      if (prior_count) {
                        shell_flow_positional_frame_t prior =
                            frames[point->owner];
                        bool limited = false;
                        if (prior.owner != SHELL_FLOW_NO_OWNER) {
                          if (!reached_positional_scalar_bytes(
                                  dep, prior, selected + 1u, actual, &width,
                                  remaining, &limited)) {
                            if (limited)
                              return false;
                            return true;
                          }
                        } else {
                          bool known;
                          if (!flow_positional_field_impl(
                                  dep, flow, schedule, frames, point->owner,
                                  selected + 1u, actual, sizeof actual, &width,
                                  &known, remaining, depth + 1u, measure,
                                  lookup, lookup_context, NULL, NULL, false))
                            return false;
                          if (!known)
                            return true;
                        }
                      }
                      if (width > sizeof actual - prefix - suffix)
                        return true;
                      if (!measure) {
                        memmove(actual + prefix, actual, width);
                        memcpy(actual, affix.prefix, prefix);
                        memcpy(actual + prefix + width, affix.suffix, suffix);
                      }
                      width += prefix + suffix;
                      if (!flow_positional_offer(
                              &candidate, &extent, destination, capacity,
                              actual, width, measure, project, project_context))
                        return true;
                    }
                    token = cmd->token_count + 1u;
                  } else if (list || sliced) {
                    forwarded |= UINT64_C(1) << (span.skipped + selected);
                    forwarded_required |= UINT64_C(1)
                                          << (span.skipped + selected);
                    token = cmd->token_count + 1u;
                  }
                  break;
                }
                selected -= contribution;
              }
              if (token > cmd->token_count)
                continue;
            } else
              token += selected;
            if (token >= cmd->token_count) {
              /* This coordinate does not exist on this source route. Only
               * a completed scalar demand can contribute an empty value. */
              if (!may_be_absent ||
                  !flow_positional_offer(&candidate, &extent, destination,
                                         capacity, "", 0u, measure, project,
                                         project_context))
                return true;
              continue;
            }
            uint64_t cost = (uint64_t)cmd->token_lens[token] + 1u;
            if (cost > *remaining)
              return false;
            *remaining -= (uint32_t)cost;
            unsigned source_index;
            if (shell_word_quoted_positional_reference(cmd->tokens[token],
                                                       cmd->token_lens[token],
                                                       &source_index)) {
              if (!frames) {
                if (!shell_flow_positional_frames_limited(
                        dep, flow, schedule, owned_frames, remaining))
                  return false;
                frames = owned_frames;
              }
              /* Reaching the replacement's raw success certifies expansion
               * completed, even when an indexed argument did not exist.
               * With nounset enabled that invocation could not succeed. */
              unsigned count =
                  shell_flow_positional_maximum(frames[point->owner]);
              if (count != UINT8_MAX && source_index > count) {
                if (!flow_positional_offer(&candidate, &extent, destination,
                                           capacity, "", 0u, measure, project,
                                           project_context))
                  return true;
              } else
                forwarded |= UINT64_C(1) << (source_index - 1u);
              continue;
            }
            shell_word_positional_slice_t joined_slice;
            bool whole_join = shell_expand_positional_word(
                                  cmd->tokens[token], cmd->token_lens[token]) ==
                              SHELL_POSITIONAL_WORD_JOINED;
            bool slice_join = shell_word_quoted_positional_slice(
                                  cmd->tokens[token], cmd->token_lens[token],
                                  &joined_slice) &&
                              joined_slice.joined;
            if (whole_join || slice_join) {
              if (!frames) {
                if (!shell_flow_positional_frames_limited(
                        dep, flow, schedule, owned_frames, remaining))
                  return false;
                frames = owned_frames;
              }
              shell_flow_positional_frame_t span = {
                  .owner = SHELL_FLOW_NO_OWNER,
                  .skipped = 0u,
                  .count = frames[point->owner].count,
                  .minimum = frames[point->owner].minimum,
                  .maximum = frames[point->owner].maximum};
              if (slice_join &&
                  !shell_reached_positional_slice_frame(&span, joined_slice))
                return true;
              if (span.count == 1u) {
                forwarded |= UINT64_C(1) << span.skipped;
                forwarded_required |= UINT64_C(1) << span.skipped;
                continue;
              }
              char actual[SHELL_REACHED_VECTOR_CAPACITY];
              size_t width;
              bool limited = false;
              if (!flow_selected_replacement_join(
                      dep, flow, schedule, frames, point->owner, span, actual,
                      sizeof actual, &width, remaining, depth, measure, lookup,
                      lookup_context, &limited)) {
                if (limited)
                  return false;
                return true;
              }
              if (!flow_positional_offer(&candidate, &extent, destination,
                                         capacity, actual, width, measure,
                                         project, project_context))
                return true;
              continue;
            }
            if (shell_word_special_reference(
                    cmd->tokens[token], cmd->token_lens[token], "#", true)) {
              if (!frames) {
                if (!shell_flow_positional_frames_limited(
                        dep, flow, schedule, owned_frames, remaining))
                  return false;
                frames = owned_frames;
              }
              char digits[SHELL_REACHED_VECTOR_CAPACITY];
              size_t width;
              bool limited = false;
              if (!reached_positional_scalar_bytes(dep, frames[point->owner],
                                                   0u, digits, &width,
                                                   remaining, &limited)) {
                if (limited)
                  return false;
                return true;
              }
              if (!flow_positional_offer(&candidate, &extent, destination,
                                         capacity, digits, width, measure,
                                         project, project_context))
                return true;
              continue;
            }
            size_t literal_width;
            if (!shell_word_visit_static_argument(cmd->tokens[token],
                                                  cmd->token_lens[token], NULL,
                                                  NULL, &literal_width)) {
              if (!frames) {
                if (!shell_flow_positional_frames_limited(
                        dep, flow, schedule, owned_frames, remaining))
                  return false;
                frames = owned_frames;
              }
              selected_replacement_composition_t composition = {
                  .dep = dep,
                  .flow = flow,
                  .schedule = schedule,
                  .frames = frames,
                  .owner = point->owner,
                  .depth = depth,
                  .lookup = lookup,
                  .lookup_context = lookup_context,
                  .frame = frames[point->owner],
                  .remaining = remaining};
              char actual[SHELL_REACHED_VECTOR_CAPACITY];
              size_t width;
              bool exact;
              if (measure && !project) {
                /* A composed successful replacement can retain byte extent
                 * even when its source fields have no common byte values. */
                composition.measure = true;
                exact = shell_word_measure_completed_positional_value(
                    cmd->tokens[token], cmd->token_lens[token],
                    selected_replacement_named, selected_replacement_position,
                    &composition, dep->entry_character_mode, false, &width);
              } else
                exact = shell_word_write_completed_positional_value(
                    cmd->tokens[token], cmd->token_lens[token],
                    selected_replacement_named, selected_replacement_position,
                    &composition, dep->entry_character_mode, actual,
                    sizeof actual, &width);
              if (composition.limited)
                return false;
              if (!exact)
                return true;
              if (!flow_positional_offer(&candidate, &extent, destination,
                                         capacity, actual, width, measure,
                                         project, project_context))
                return true;
              continue;
            }
            if (project) {
              size_t width;
              if (!shell_word_write_static_argument(
                      cmd->tokens[token], cmd->token_lens[token], destination,
                      capacity, &width) ||
                  !flow_positional_offer(&candidate, &extent, destination,
                                         capacity, destination, width, measure,
                                         project, project_context))
                return true;
            } else if (!candidate) {
              if (!shell_word_write_static_argument(
                      cmd->tokens[token], cmd->token_lens[token], destination,
                      capacity, &extent))
                return true;
              candidate = true;
            } else {
              positional_field_comparison_t comparison = {destination, extent,
                                                          0u, true};
              size_t decoded;
              if (!shell_word_visit_static_argument(
                      cmd->tokens[token], cmd->token_lens[token],
                      measure ? NULL : positional_field_byte, &comparison,
                      &decoded) ||
                  (!measure && !comparison.same) || decoded != extent)
                return true;
            }
          }
          needed = forwarded;
          optional = forwarded & ~forwarded_required;
        }
        break;
      case SHELL_FLOW_FILE_SETUP:
        if (!cmd || !shell_dep_literal_setup_preserves_scalars(cmd))
          return true;
        break;
      case SHELL_FLOW_SCOPE_ENTRY:
      case SHELL_FLOW_SCOPE_RESTORE:
      case SHELL_FLOW_PIPELINE_STATUS:
        return true;
      default:
        break;
      }
    }
    /* The query is at invocation entry, before that invocation can mutate
     * the positional frame. Every reached occurrence of its owner agrees. */
    if (cmd && point->owner == owner &&
        (point->kind == SHELL_FLOW_INVOKE ||
         point->kind == SHELL_FLOW_PREDICATE ||
         point->kind == SHELL_FLOW_JOB_CAPTURE ||
         point->kind == SHELL_FLOW_ENTRY_SCALAR_STORE)) {
      observed = true;
      uint64_t bit = UINT64_C(1) << (index - 1u);
      if (completed && !(needed & ~optional & bit))
        optional |= bit;
      else
        optional &= ~bit;
      needed |= bit;
    }
    demand[at] = needed;
    empty_ok[at] = optional;
  }
  if (observed && candidate && !demand[SHELL_FLOW_ENTRY_ID]) {
    *known = true;
    *written = extent;
  }
  return true;
}

/* A selected pair can be forwarded without changing its ordinal delta
 * only if both coordinates are actual pure positional fields. */
static bool flow_pair_forwarded_coordinate(const shell_dep_cmd_t *cmd,
                                           shell_flow_positional_frame_t frame,
                                           unsigned selected,
                                           unsigned *source) {
  unsigned start = cmd->effective_command_token + 2u;
  for (unsigned token = start; token < cmd->token_count; ++token) {
    const char *word = cmd->tokens[token];
    size_t width = cmd->token_lens[token];
    if (shell_word_bare_split_reference(word, width))
      return false;
    bool whole = shell_expand_positional_word(word, width) ==
                 SHELL_POSITIONAL_WORD_VECTOR;
    shell_word_positional_slice_t request;
    bool sliced = shell_word_quoted_positional_slice(word, width, &request) &&
                  !request.joined;
    shell_word_positional_affix_t affix;
    unsigned repetitions;
    if (shell_word_positional_affixes(word, width, &affix) ||
        shell_word_repeated_positional_vectors(word, width, &repetitions))
      return false;
    if (whole || sliced) {
      shell_flow_positional_frame_t span = {.owner = SHELL_FLOW_NO_OWNER,
                                            .count = frame.count,
                                            .minimum = frame.minimum,
                                            .maximum = frame.maximum};
      if (sliced && !shell_reached_positional_slice_frame(&span, request))
        return false;
      if (span.count == UINT8_MAX) {
        if (whole && selected < shell_flow_positional_minimum(frame)) {
          *source = selected + 1u;
          return true;
        }
        return false;
      }
      if (selected < span.count) {
        *source = span.skipped + selected + 1u;
        return true;
      }
      selected -= span.count;
      continue;
    }
    if (!selected) {
      return shell_word_quoted_positional_reference(word, width, source) &&
             *source <= shell_flow_positional_minimum(frame);
    }
    --selected;
  }
  return false;
}

bool shell_reached_positional_pair_project_limited(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_positional_frame_t *frames, uint8_t owner, unsigned left,
    unsigned right, size_t *value, bool *known, uint32_t *remaining,
    shell_reached_positional_pair_project_fn project, void *context,
    shell_reached_positional_named_lookup_fn lookup, void *lookup_context) {
  *known = false;
  if (!schedule->acyclic || !left || !right || left > SHELL_DEP_MAX_TOKENS ||
      right > SHELL_DEP_MAX_TOKENS)
    return true;
  unsigned low = left < right ? left : right;
  unsigned delta = left < right ? right - left : left - right;
  unsigned ceiling = SHELL_DEP_MAX_TOKENS - delta;
  uint64_t valid = (UINT64_C(1) << ceiling) - 1u;
  uint64_t demand[SHELL_FLOW_MAX_POINTS] = {0};
  uint32_t charge = 3u * flow->point_count;
  if (charge > *remaining)
    return false;
  *remaining -= charge;
  bool candidate = false, observed = false;
  size_t selected = 0u;
  for (uint16_t j = schedule->order.count; j; --j) {
    uint16_t at = schedule->order.points[j - 1u];
    const shell_flow_point_t *point = &flow->points[at];
    uint64_t needed = 0u;
    for (uint8_t e = 0; e < point->successor_count; ++e)
      needed |= demand[point->successor[e]];
    const shell_dep_cmd_t *cmd =
        point->owner < dep->node_count &&
                dep->nodes[point->owner].type == SHELL_NODE_CMD
            ? &dep->nodes[point->owner].cmd
            : NULL;
    if (needed) {
      unsigned shift, first, fixed, vectors, slices;
      bool shifting = cmd && shell_dep_literal_positional_shift(cmd, &shift);
      switch (point->kind) {
      case SHELL_FLOW_INVOKE:
        if (!flow_positional_invocation_preserves(cmd, shifting) &&
            !(cmd &&
              shell_dep_positional_set_shape(cmd, &fixed, &vectors, &slices)))
          return true;
        break;
      case SHELL_FLOW_RETURN_FAILURE:
        if (cmd &&
            shell_dep_positional_set_shape(cmd, &fixed, &vectors, &slices))
          return true;
        break;
      case SHELL_FLOW_RETURN_SUCCESS:
        if (shifting) {
          if (shift >= ceiling || (needed & ~(valid >> shift)))
            return true;
          needed <<= shift;
        } else if (cmd && flow_positional_mutator(cmd)) {
          if (!shell_dep_literal_positional_set(cmd, &first)) {
            if (!shell_dep_positional_set_shape(cmd, &fixed, &vectors, &slices))
              return true;
            if (vectors || slices) {
              if (!frames)
                return true;
              uint64_t forwarded = 0u;
              while (needed) {
                unsigned at = shell_ctz64(needed), a, b;
                needed &= needed - 1u;
                if (!flow_pair_forwarded_coordinate(cmd, frames[point->owner],
                                                    at, &a) ||
                    !flow_pair_forwarded_coordinate(cmd, frames[point->owner],
                                                    at + delta, &b) ||
                    b < a || b - a != delta || !a || a > ceiling)
                  return true;
                forwarded |= UINT64_C(1) << (a - 1u);
              }
              needed = forwarded;
              break;
            }
            first = cmd->effective_command_token + 2u;
          }
          while (needed) {
            unsigned index = shell_ctz64(needed);
            needed &= needed - 1u;
            unsigned a = first + index + (left > right ? delta : 0u);
            unsigned b = first + index + (left < right ? delta : 0u);
            if (a >= cmd->token_count || b >= cmd->token_count)
              return true;
            uint64_t cost =
                (uint64_t)cmd->token_lens[a] + cmd->token_lens[b] + 1u;
            if (cost > *remaining)
              return false;
            *remaining -= (uint32_t)cost;
            char x[SHELL_REACHED_VECTOR_CAPACITY],
                y[SHELL_REACHED_VECTOR_CAPACITY];
            size_t xn, yn, verdict;
            char *outputs[2] = {x, y};
            size_t *lengths[2] = {&xn, &yn};
            unsigned tokens[2] = {a, b};
            for (unsigned side = 0; side < 2u; ++side) {
              unsigned token = tokens[side];
              if (shell_word_write_static_argument(
                      cmd->tokens[token], cmd->token_lens[token], outputs[side],
                      SHELL_REACHED_VECTOR_CAPACITY, lengths[side]))
                continue;
              if (!frames || !lookup)
                return true;
              selected_replacement_composition_t input = {
                  .dep = dep,
                  .flow = flow,
                  .schedule = schedule,
                  .frames = frames,
                  .frame = frames[point->owner],
                  .owner = point->owner,
                  .remaining = remaining,
                  .lookup = lookup,
                  .lookup_context = lookup_context};
              bool exact = shell_word_write_completed_positional_value(
                  cmd->tokens[token], cmd->token_lens[token],
                  selected_replacement_named, selected_replacement_position,
                  &input, dep->entry_character_mode, outputs[side],
                  SHELL_REACHED_VECTOR_CAPACITY, lengths[side]);
              if (input.limited)
                return false;
              if (!exact)
                return true;
            }
            if (!project(x, xn, y, yn, &verdict, context) ||
                (candidate && selected != verdict))
              return true;
            candidate = true;
            selected = verdict;
          }
        }
        break;
      case SHELL_FLOW_FILE_SETUP:
        if (!cmd || !shell_dep_literal_setup_preserves_scalars(cmd))
          return true;
        break;
      case SHELL_FLOW_SCOPE_ENTRY:
      case SHELL_FLOW_SCOPE_RESTORE:
      case SHELL_FLOW_PIPELINE_STATUS:
        return true;
      default:
        break;
      }
    }
    if (cmd && point->owner == owner &&
        (point->kind == SHELL_FLOW_INVOKE ||
         point->kind == SHELL_FLOW_PREDICATE)) {
      observed = true;
      needed |= UINT64_C(1) << (low - 1u);
    }
    demand[at] = needed;
  }
  if (observed && candidate && !demand[SHELL_FLOW_ENTRY_ID]) {
    *known = true;
    *value = selected;
  }
  return true;
}

bool shell_flow_positional_field_with_frames_limited(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_positional_frame_t *frames, uint8_t owner, unsigned index,
    char *destination, size_t capacity, size_t *written, bool *known,
    uint32_t *remaining) {
  return flow_positional_field_impl(
      dep, flow, schedule, frames, owner, index, destination, capacity, written,
      known, remaining, 0u, false, NULL, NULL, NULL, NULL, false);
}

bool shell_reached_positional_field_with_bindings_limited(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_positional_frame_t *frames, uint8_t owner, unsigned index,
    char *destination, size_t capacity, size_t *written, bool *known,
    uint32_t *remaining, shell_reached_positional_named_lookup_fn lookup,
    void *context) {
  return flow_positional_field_impl(
      dep, flow, schedule, frames, owner, index, destination, capacity, written,
      known, remaining, 0u, false, lookup, context, NULL, NULL, false);
}

/* Completed scalar expansion, unlike an actual vector slot, can offer
 * empty bytes on a route with no such position. */
bool shell_reached_positional_scalar_with_bindings_limited(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_positional_frame_t *frames, uint8_t owner, unsigned index,
    char *destination, size_t capacity, size_t *written, bool *known,
    uint32_t *remaining, shell_reached_positional_named_lookup_fn lookup,
    void *context) {
  return flow_positional_field_impl(
      dep, flow, schedule, frames, owner, index, destination, capacity, written,
      known, remaining, 0u, false, lookup, context, NULL, NULL, true);
}

bool shell_reached_positional_field_extent_limited(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_positional_frame_t *frames, uint8_t owner, unsigned index,
    size_t *written, bool *known, uint32_t *remaining,
    shell_reached_positional_named_lookup_fn lookup, void *context) {
  char scratch[SHELL_REACHED_VECTOR_CAPACITY];
  return flow_positional_field_impl(
      dep, flow, schedule, frames, owner, index, scratch, sizeof scratch,
      written, known, remaining, 0u, true, lookup, context, NULL, NULL, false);
}

bool shell_reached_positional_field_project_limited(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_positional_frame_t *frames, uint8_t owner, unsigned index,
    size_t *value, bool *known, uint32_t *remaining,
    shell_reached_positional_project_fn project, void *project_context,
    shell_reached_positional_named_lookup_fn lookup, void *lookup_context) {
  char scratch[SHELL_REACHED_VECTOR_CAPACITY];
  return flow_positional_field_impl(
      dep, flow, schedule, frames, owner, index, scratch, sizeof scratch, value,
      known, remaining, 0u, false, lookup, lookup_context, project,
      project_context, false);
}

static bool flow_positional_nonempty(const char *bytes, size_t length,
                                     size_t *value, void *context) {
  (void)bytes;
  (void)context;
  *value = length != 0u;
  return true;
}

bool shell_reached_positional_field_nonempty_limited(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_positional_frame_t *frames, uint8_t owner, unsigned index,
    bool *nonempty, bool *known, uint32_t *remaining,
    shell_reached_positional_named_lookup_fn lookup, void *context) {
  size_t value;
  if (!shell_reached_positional_field_project_limited(
          dep, flow, schedule, frames, owner, index, &value, known, remaining,
          flow_positional_nonempty, NULL, lookup, context))
    return false;
  *nonempty = *known && value != 0u;
  return true;
}

bool shell_reached_positional_join_extent_limited(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_positional_frame_t *frames, uint8_t owner,
    shell_flow_positional_frame_t span, size_t *written, bool *known,
    uint32_t *remaining, shell_reached_positional_named_lookup_fn lookup,
    void *context) {
  char scratch[SHELL_REACHED_VECTOR_CAPACITY];
  bool limited = false;
  *known = flow_selected_replacement_join(
      dep, flow, schedule, frames, owner, span, scratch, sizeof scratch,
      written, remaining, 0u, true, lookup, context, &limited);
  return !limited;
}

bool shell_flow_positional_field_limited(const shell_dep_graph_t *dep,
                                         const shell_flow_graph_t *flow,
                                         const shell_flow_schedule_t *schedule,
                                         uint8_t owner, unsigned index,
                                         char *destination, size_t capacity,
                                         size_t *written, bool *known,
                                         uint32_t *remaining) {
  return shell_flow_positional_field_with_frames_limited(
      dep, flow, schedule, NULL, owner, index, destination, capacity, written,
      known, remaining);
}

void shell_flow_getopts_fresh_batches(const shell_dep_graph_t *dep,
                                      const shell_flow_graph_t *flow,
                                      const shell_flow_point_set_t *reached,
                                      shell_flow_owner_set_t *out) {
  shell_flow_getopts_index_t index;
  shell_flow_getopts_index_build(dep, flow, reached, &index);
  *out = index.fresh_batches;
}

bool shell_flow_walk_reverse(const shell_flow_graph_t *graph,
                             const shell_flow_reverse_t *index,
                             const uint16_t *roots, uint16_t root_count,
                             shell_flow_visit_fn visit, void *context) {
  shell_flow_cursor_t cursor;
  shell_flow_cursor_init_reverse(&cursor, graph, index, roots, root_count);
  return walk_cursor(&cursor, visit, context);
}

static inline SHELL_NONNULL(1, 2, 3, 8) bool flow_reverse_close(
    const shell_flow_graph_t *graph, const shell_flow_reverse_t *index,
    const uint16_t *roots, uint16_t root_count,
    const shell_flow_point_set_t *cuts, const shell_flow_edge_cuts_t *edges,
    const shell_flow_point_set_t *universe, shell_flow_point_set_t *out,
    uint32_t *remaining) {
  uint16_t pending[SHELL_FLOW_MAX_POINTS], count = 0;
  while (root_count) {
    uint16_t id = roots[--root_count];
    if ((!cuts || !shell_flow_point_contains(cuts, id)) &&
        (!universe || shell_flow_point_contains(universe, id)))
      flow_push_unseen(out->bits, pending, &count, id);
  }
  while (count) {
    if (remaining) {
      if (!*remaining)
        return false;
      --*remaining;
    }
    uint16_t id = pending[--count];
    ORIGIN_WORK(SHELLSPLIT_TEST_WORK_FLOW_REVERSE_CLOSE_VISIT);
    shell_flow_adjacency_t adjacent = shell_flow_incoming(index, id);
    while (adjacent.count) {
      uint16_t from = adjacent.points[--adjacent.count];
      if ((cuts && shell_flow_point_contains(cuts, from)) ||
          (universe && !shell_flow_point_contains(universe, from)))
        continue;
      if (edges) {
        const shell_flow_point_t *point = &graph->points[from];
        bool allowed = false;
        for (unsigned j = 0; j < point->successor_count; ++j)
          allowed |= point->successor[j] == id &&
                     !shell_flow_point_contains(&edges->edge[j], from);
        if (!allowed)
          continue;
      }
      flow_push_unseen(out->bits, pending, &count, from);
    }
  }
  return true;
}

void shell_flow_reverse_index(const shell_flow_graph_t *graph,
                              const shell_flow_reverse_t *index,
                              const uint16_t *roots, uint16_t root_count,
                              shell_flow_point_set_t *out) {
  memset(out->bits, 0, (graph->point_count + 7u) / 8u);
  flow_reverse_close(graph, index, roots, root_count, NULL, NULL, NULL, out,
                     NULL);
}

void shell_flow_reverse_extend(const shell_flow_graph_t *graph,
                               const shell_flow_reverse_t *index,
                               const uint16_t *roots, uint16_t root_count,
                               shell_flow_point_set_t *closed) {
  flow_reverse_close(graph, index, roots, root_count, NULL, NULL, NULL, closed,
                     NULL);
}

void shell_flow_reverse_cut_index(const shell_flow_graph_t *graph,
                                  const shell_flow_reverse_t *index,
                                  const uint16_t *roots, uint16_t root_count,
                                  const shell_flow_point_set_t *cuts,
                                  shell_flow_point_set_t *out) {
  memset(out->bits, 0, (graph->point_count + 7u) / 8u);
  flow_reverse_close(graph, index, roots, root_count, cuts, NULL, NULL, out,
                     NULL);
}

void shell_flow_reverse_edge_cut_index(const shell_flow_graph_t *graph,
                                       const shell_flow_reverse_t *index,
                                       const uint16_t *roots,
                                       uint16_t root_count,
                                       const shell_flow_edge_cuts_t *cuts,
                                       shell_flow_point_set_t *out) {
  memset(out->bits, 0, (graph->point_count + 7u) / 8u);
  flow_reverse_close(graph, index, roots, root_count, NULL, cuts, NULL, out,
                     NULL);
}

void shell_flow_reverse_edge_cut_extend(const shell_flow_graph_t *graph,
                                        const shell_flow_reverse_t *index,
                                        const uint16_t *roots,
                                        uint16_t root_count,
                                        const shell_flow_edge_cuts_t *cuts,
                                        shell_flow_point_set_t *closed) {
  flow_reverse_close(graph, index, roots, root_count, NULL, cuts, NULL, closed,
                     NULL);
}

void shell_flow_reverse_project(const shell_flow_graph_t *graph,
                                const shell_flow_reverse_t *index,
                                const uint16_t *roots, uint16_t root_count,
                                const shell_flow_point_set_t *universe,
                                const shell_flow_edge_cuts_t *cuts, bool extend,
                                shell_flow_point_set_t *out) {
  if (!extend)
    memset(out->bits, 0, (graph->point_count + 7u) / 8u);
  flow_reverse_close(graph, index, roots, root_count, NULL, cuts, universe, out,
                     NULL);
}

bool shell_flow_point_closure_metered(const shell_flow_graph_t *graph,
                                      const shell_flow_reverse_t *reverse,
                                      uint16_t start,
                                      const shell_flow_edge_cuts_t *cuts,
                                      uint32_t *remaining,
                                      shell_flow_point_set_t *out) {
  memset(out->bits, 0, (graph->point_count + 7u) / 8u);
  if (reverse)
    return flow_reverse_close(graph, reverse, &start, 1u, NULL, cuts, NULL, out,
                              remaining);
  uint16_t pending[SHELL_FLOW_MAX_POINTS], count = 0;
  flow_push_unseen(out->bits, pending, &count, start);
  return flow_forward_search(graph, NULL, out->bits, pending, count, NULL, cuts,
                             remaining) != FLOW_SEARCH_BUDGET_EXHAUSTED;
}

/* A filtered adjacency is still a contiguous slice: a source has at
 * most two successors. The reset bits refer to their original lanes. */
static inline SHELL_NONNULL(1) shell_flow_adjacency_t
    flow_retained_outgoing(const shell_flow_graph_t *graph, uint16_t id,
                           const shell_flow_edge_cuts_t *cuts) {
  shell_flow_adjacency_t next = shell_flow_outgoing(graph, id);
  if (!cuts || !next.count)
    return next;
  if (next.count == 2 && shell_flow_point_contains(&cuts->edge[1], id))
    --next.count;
  if (shell_flow_point_contains(&cuts->edge[0], id)) {
    ++next.points;
    --next.count;
  }
  return next;
}

static inline SHELL_NONNULL(1, 2) void flow_kahn_count_edges(
    const shell_flow_graph_t *graph, uint16_t *degree, uint16_t id,
    const shell_flow_edge_cuts_t *cuts) {
  shell_flow_adjacency_t next = flow_retained_outgoing(graph, id, cuts);
  for (uint16_t edge = 0; edge < next.count; ++edge)
    ++degree[next.points[edge]];
}

static SHELL_NONNULL(1, 2, 3, 4, 5) uint16_t
    flow_kahn_prefix(const shell_flow_graph_t *graph,
                     const shell_flow_point_set_t *reached, uint16_t *degree,
                     uint16_t *points, uint16_t *reached_count,
                     const shell_flow_edge_cuts_t *cuts) {
  uint16_t n = graph->point_count, total = 0;
  unsigned bytes = (n + 7u) / 8u, remainder = n % 8u;
  memset(degree, 0, n * sizeof(*degree));
  for (unsigned byte = 0; byte < bytes; ++byte) {
    unsigned bits = flow_live_bits(reached, byte, bytes, remainder);
    uint16_t first = (uint16_t)(8u * byte);
    if (bits == UINT8_MAX) {
      total += 8u;
      for (uint16_t id = first; id < first + 8u; ++id)
        flow_kahn_count_edges(graph, degree, id, cuts);
    } else {
      for (; bits; bits &= bits - 1u) {
        ++total;
        flow_kahn_count_edges(graph, degree,
                              (uint16_t)(first + shell_ctz32(bits)), cuts);
      }
    }
  }
  uint16_t tail = 0;
  /* There is at most one zero-indegree seed before removing reset edges. */
  for (unsigned byte = 0; byte < bytes && (cuts || !tail); ++byte) {
    unsigned bits = flow_live_bits(reached, byte, bytes, remainder);
    uint16_t first = (uint16_t)(8u * byte);
    if (bits == UINT8_MAX) {
      for (uint16_t id = first; id < first + 8u; ++id)
        if (!degree[id]) {
          points[tail++] = id;
          if (!cuts)
            break;
        }
    } else {
      for (; bits; bits &= bits - 1u) {
        uint16_t id = (uint16_t)(first + shell_ctz32(bits));
        if (!degree[id]) {
          points[tail++] = id;
          if (!cuts)
            break;
        }
      }
    }
  }
  for (uint16_t head = 0; head < tail; ++head) {
    shell_flow_adjacency_t next =
        flow_retained_outgoing(graph, points[head], cuts);
    for (uint16_t edge = 0; edge < next.count; ++edge) {
      uint16_t to = next.points[edge];
      if (--degree[to] == 0)
        points[tail++] = to;
    }
  }
  *reached_count = total;
  return tail;
}

void shell_flow_order_build(const shell_flow_graph_t *graph,
                            const shell_flow_point_set_t *reached,
                            shell_flow_order_t *out) {
  uint16_t degree[SHELL_FLOW_MAX_POINTS], total;
  uint16_t prefix =
      flow_kahn_prefix(graph, reached, degree, out->points, &total, NULL);
  out->acyclic = prefix == total;
  out->count = out->acyclic ? prefix : 0;
}

enum { FLOW_COMPONENT_EDGES = 3u, FLOW_COMPONENT_SELF = 4u };

/* Cache the retained original edge ordinals in each DFS frame. The
 * mask needs one byte, just like the former next-edge cursor. */
static inline SHELL_NONNULL(1) uint8_t
    flow_component_edge_mask(const shell_flow_graph_t *graph, uint16_t at,
                             const shell_flow_edge_cuts_t *cuts) {
  shell_flow_adjacency_t next = flow_retained_outgoing(graph, at, cuts);
  ORIGIN_WORK(SHELLSPLIT_TEST_WORK_FLOW_COMPONENT_EDGE_MASK);
  if (!next.count)
    return 0;
  unsigned first = (unsigned)(next.points - graph->points[at].successor);
  return (uint8_t)(((1u << next.count) - 1u) << first);
}

/* The DFS stack holds unfinished edge scans; live holds points discovered
 * but not yet assigned to a component. A DFS frame can finish before its
 * point leaves live. Off-tree edges use the target's discovery rank only
 * while it is still live. */
static SHELL_NONNULL(1, 3, 4, 5, 6) void flow_component_search(
    const shell_flow_graph_t *graph, uint16_t root, uint16_t *discovery,
    shell_flow_components_t *out, uint16_t *serial, uint16_t *members,
    const shell_flow_edge_cuts_t *cuts) {
  uint16_t stack[SHELL_FLOW_MAX_POINTS], live[SHELL_FLOW_MAX_POINTS];
  uint16_t low[SHELL_FLOW_MAX_POINTS];
  uint8_t edge[SHELL_FLOW_MAX_POINTS];
  uint16_t depth = 1, live_count = 1;
  stack[0] = live[0] = root;
  edge[0] = flow_component_edge_mask(graph, root, cuts);
  discovery[root] = low[root] = ++*serial;
  while (depth) {
    uint16_t frame = depth - 1u, from = stack[frame];
    unsigned remaining = edge[frame] & FLOW_COMPONENT_EDGES;
    if (remaining) {
      unsigned ordinal = shell_ctz32(remaining);
      uint16_t to = graph->points[from].successor[ordinal];
      edge[frame] &= (uint8_t)~(1u << ordinal);
      if (to == from)
        edge[frame] |= FLOW_COMPONENT_SELF;
      if (!discovery[to]) {
        discovery[to] = low[to] = ++*serial;
        live[live_count++] = to;
        edge[depth] = flow_component_edge_mask(graph, to, cuts);
        stack[depth++] = to;
      } else if (out->component[to] == SHELL_FLOW_NO_POINT &&
                 discovery[to] < low[from]) {
        low[from] = discovery[to];
      }
      continue;
    }
    --depth;
    if (low[from] == discovery[from]) {
      uint16_t v;
      do {
        v = live[--live_count];
        out->component[v] = out->count;
        out->points[(*members)++] = v;
      } while (v != from);
      unsigned size = *members - out->offsets[out->count];
      if (size > 1u || (edge[frame] & FLOW_COMPONENT_SELF))
        shell_flow_point_insert(&out->cyclic, out->count);
      out->offsets[++out->count] = *members;
    }
    if (depth && low[from] < low[stack[depth - 1u]])
      low[stack[depth - 1u]] = low[from];
  }
}

static SHELL_NONNULL(2, 3) void flow_component_reset(
    uint16_t n, uint16_t *discovery, shell_flow_components_t *out) {
  memset(discovery, 0, n * sizeof(*discovery));
  memset(out->component, 0xff, n * sizeof(*out->component));
  memset(out->cyclic.bits, 0, (n + 7u) / 8u);
  out->count = out->offsets[0] = 0;
}

/* Both Tarjan entry points consume the original reached set. In a
 * residual run only positive indegree vertices remain, so the existing
 * Kahn degree array filters emitted points without another bitmap. */
static SHELL_NONNULL(1, 2, 4, 5, 6, 7) void flow_component_roots(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *reached,
    const uint16_t *degree, uint16_t *discovery, shell_flow_components_t *out,
    uint16_t *serial, uint16_t *members, uint16_t limit,
    const shell_flow_edge_cuts_t *cuts) {
  unsigned n = graph->point_count, bytes = (n + 7u) / 8u, tail = n % 8u;
  for (unsigned byte = 0; byte < bytes; ++byte) {
    unsigned bits = flow_live_bits(reached, byte, bytes, tail);
    uint16_t first = (uint16_t)(8u * byte);
    if (bits == UINT8_MAX) {
      for (uint16_t v = first; v < first + 8u; ++v)
        if (!discovery[v] && (!degree || degree[v])) {
          flow_component_search(graph, v, discovery, out, serial, members,
                                cuts);
          if (*members == limit)
            return;
        }
    } else {
      for (; bits; bits &= bits - 1u) {
        uint16_t v = (uint16_t)(first + shell_ctz32(bits));
        if (!discovery[v] && (!degree || degree[v])) {
          flow_component_search(graph, v, discovery, out, serial, members,
                                cuts);
          if (*members == limit)
            return;
        }
      }
    }
  }
}

void shell_flow_components_build(const shell_flow_graph_t *graph,
                                 const shell_flow_point_set_t *reached,
                                 shell_flow_components_t *out) {
  uint16_t n = graph->point_count, serial = 0, members = 0;
  uint16_t discovery[SHELL_FLOW_MAX_POINTS];
  flow_component_reset(n, discovery, out);
  flow_component_roots(graph, reached, NULL, discovery, out, &serial, &members,
                       n, NULL);
}

/* Once Kahn's queue empties, only remaining vertices have positive
 * degree. No edge goes from one of them to an emitted vertex: it would
 * have prevented that vertex's degree from reaching zero. DFS can use
 * the original edge lists without consulting a residual bitmap. */
static SHELL_NONNULL(1, 2, 3, 6) void flow_residual_components(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *reached,
    const uint16_t *degree, uint16_t total, uint16_t prefix,
    shell_flow_schedule_t *schedule, const shell_flow_edge_cuts_t *cuts) {
  shell_flow_components_t *out = &schedule->components;
  uint16_t n = graph->point_count, serial = 0, members = 0;
  uint16_t discovery[SHELL_FLOW_MAX_POINTS];

  /* Park the emitted prefix above the residual's member output. The
   * member builder uses exactly total - prefix slots below it. */
  uint16_t *emitted = out->points + (total - prefix);
  if (prefix)
    memcpy(emitted, schedule->order.points, prefix * sizeof(*emitted));
  flow_component_reset(n, discovery, out);
  flow_component_roots(graph, reached, degree, discovery, out, &serial,
                       &members, total - prefix, cuts);

  /* The reverse of the emitted prefix gives sink-first singleton
   * components. Reverse in place, then assign the corresponding IDs. */
  for (uint16_t lo = 0; lo < prefix / 2u; ++lo) {
    uint16_t hi = prefix - 1u - lo;
    uint16_t v = emitted[lo];
    emitted[lo] = emitted[hi];
    emitted[hi] = v;
  }
  for (; members < total; ++members) {
    out->component[out->points[members]] = out->count;
    out->offsets[++out->count] = members + 1u;
  }
}

static SHELL_NONNULL(1, 2, 3) void flow_schedule_build_retained(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *reached,
    shell_flow_schedule_t *out, const shell_flow_edge_cuts_t *cuts) {
  uint16_t degree[SHELL_FLOW_MAX_POINTS], total;
  uint16_t prefix =
      flow_kahn_prefix(graph, reached, degree, out->order.points, &total, cuts);
  out->acyclic = prefix == total;
  if (out->acyclic) {
    out->order.acyclic = true;
    out->order.count = total;
  } else {
    flow_residual_components(graph, reached, degree, total, prefix, out, cuts);
  }
}

void shell_flow_schedule_build(const shell_flow_graph_t *graph,
                               const shell_flow_point_set_t *reached,
                               shell_flow_schedule_t *out) {
  flow_schedule_build_retained(graph, reached, out, NULL);
}

/* Keep one pending occurrence per point. A packed mask is also used
 * for deferred points, so SCC scheduling doesn't grow per-point storage. */
typedef struct {
  uint16_t pending[SHELL_FLOW_MAX_POINTS], count;
  shell_flow_point_set_t queued;
} flow_label_work_t;

static inline SHELL_NONNULL(1) void flow_label_push(flow_label_work_t *work,
                                                    uint16_t id) {
  if (!shell_flow_point_contains(&work->queued, id)) {
    shell_flow_point_insert(&work->queued, id);
    work->pending[work->count++] = id;
  }
}

static inline SHELL_NONNULL(1) uint16_t
    flow_label_pop(flow_label_work_t *work) {
  uint16_t id = work->pending[--work->count];
  work->queued.bits[id / 8u] &= (uint8_t)~(1u << (id % 8u));
  return id;
}

enum { FLOW_COMPONENT_WORDS = (SHELL_FLOW_MAX_POINTS + 63u) / 64u };
_Static_assert(FLOW_COMPONENT_WORDS <= 64,
               "one summary word covers all component work");

typedef struct {
  flow_label_work_t work;
  const shell_flow_components_t *components;
  uint64_t active[FLOW_COMPONENT_WORDS], active_words;
  uint16_t component;
  bool reverse;
} flow_scheduled_work_t;

static inline SHELL_NONNULL(1) void flow_scheduled_work_reset(
    flow_scheduled_work_t *state, uint16_t n,
    const shell_flow_components_t *components, bool reverse) {
  state->work.count = 0;
  memset(state->work.queued.bits, 0, (n + 7u) / 8u);
  state->components = components;
  state->component = SHELL_FLOW_NO_POINT;
  state->active_words = 0;
  state->reverse = reverse;
}

/* Future components are scheduled by sink-first ID. A summary word
 * skips empty words and inactive components without scanning members.
 * A group's first insertion initializes that word; no full clear needed. */
static inline SHELL_NONNULL(1) void flow_scheduled_queue(
    flow_scheduled_work_t *state, uint16_t at) {
  if (!state->components) {
    flow_label_push(&state->work, at);
    return;
  }
  uint16_t c = state->components->component[at];
  if (c == state->component) {
    flow_label_push(&state->work, at);
  } else if (!shell_flow_point_contains(&state->work.queued, at)) {
    shell_flow_point_insert(&state->work.queued, at);
    unsigned word = c / 64u;
    uint64_t w = UINT64_C(1) << word;
    uint64_t b = UINT64_C(1) << (c % 64u);
    if (!(state->active_words & w)) {
      state->active[word] = b;
      state->active_words |= w;
    } else {
      state->active[word] |= b;
    }
  }
}

static inline SHELL_NONNULL(1) void flow_scheduled_work_start(
    flow_scheduled_work_t *state, uint16_t n, uint16_t start,
    const shell_flow_components_t *components) {
  flow_scheduled_work_reset(state, n, components, false);
  flow_scheduled_queue(state, start);
}

static inline unsigned flow_scheduled_bit(uint64_t bits, bool reverse) {
  return reverse ? (unsigned)shell_ctz64(bits)
                 : 63u - (unsigned)shell_clz64(bits);
}

static inline SHELL_NONNULL(1) bool flow_scheduled_ready(
    flow_scheduled_work_t *state) {
  while (!state->work.count && state->active_words) {
    unsigned word = flow_scheduled_bit(state->active_words, state->reverse);
    uint64_t active = state->active[word];
    unsigned bit = flow_scheduled_bit(active, state->reverse);
    state->active[word] = active & ~(UINT64_C(1) << bit);
    if (!state->active[word])
      state->active_words &= ~(UINT64_C(1) << word);
    uint16_t c = (uint16_t)(64u * word + bit);
    state->component = c;
#ifdef SHELLSPLIT_TEST_SOURCE_SCANS
    shellsplit_test_metadata_charge(
        SHELLSPLIT_TEST_WORK_FLOW_COMPONENT_ACTIVATE);
#endif
    const shell_flow_components_t *components = state->components;
    for (uint16_t j = components->offsets[c]; j < components->offsets[c + 1u];
         ++j) {
      uint16_t at = components->points[j];
      if (shell_flow_point_contains(&state->work.queued, at))
        state->work.pending[state->work.count++] = at;
    }
  }
  return state->work.count != 0;
}

static inline SHELL_NONNULL(1) uint16_t
    flow_scheduled_next(flow_scheduled_work_t *state) {
  return flow_scheduled_ready(state) ? flow_label_pop(&state->work)
                                     : SHELL_FLOW_NO_POINT;
}

static SHELL_NONNULL(1, 2, 4) void flow_aux_alias_step(
    const shell_flow_graph_t *graph, const shell_flow_aux_edit_index_t *edits,
    uint16_t at, uint16_t *incoming,
    const shell_flow_aux_writer_origins_t *origins,
    flow_scheduled_work_t *work) {
  uint16_t after = incoming[at];
  if (!after)
    return;
  const shell_flow_point_t *point = &graph->points[at];
  if (point->kind == SHELL_FLOW_FILE_SETUP) {
    if (((after & SHELL_FLOW_AUX_ALIAS_MASK) &&
         shell_flow_owner_contains(&edits->opaque, point->owner)) ||
        (origins && shell_flow_owner_contains(&origins->opaque, point->owner)))
      after |= SHELL_FLOW_AUX_ALIASES_UNKNOWN;
  } else if (point->kind == SHELL_FLOW_RETURN_SUCCESS) {
    shell_flow_aux_edit_t edit = shell_flow_aux_edit(edits, point->owner);
    if (edit.kind == SHELL_DEP_AUX_EDIT_REBIND) {
      unsigned dest = 1u << (edit.target_fd - 3u);
      after &= (uint16_t)~dest;
      if (origins && shell_flow_owner_contains(&origins->writers, point->owner))
        after |= (uint16_t)dest;
    } else if (edit.kind && edit.kind != SHELL_DEP_AUX_EDIT_PRESERVE &&
               (after & SHELL_FLOW_AUX_ALIAS_MASK)) {
      unsigned source = 1u << (edit.source_fd - 3u);
      if (edit.kind == SHELL_DEP_AUX_EDIT_CLOSE)
        after &= (uint16_t)~source;
      else {
        unsigned dest = 1u << (edit.target_fd - 3u);
        unsigned copy = (after & source) ? dest : 0u;
        unsigned kill =
            dest | (edit.kind == SHELL_DEP_AUX_EDIT_MOVE ? source : 0u);
        after = (uint16_t)((after & ~kill) | copy);
      }
    }
  }
  shell_flow_adjacency_t next = shell_flow_outgoing(graph, at);
  for (uint16_t j = 0; j < next.count; ++j) {
    uint16_t to = next.points[j];
    if ((incoming[to] & after) == after)
      continue;
    incoming[to] |= after;
    if (work)
      flow_scheduled_queue(work, to);
  }
}

static SHELL_NONNULL(1, 2, 3, 7) void flow_aux_alias_index(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const shell_flow_aux_edit_index_t *edits,
    const shell_flow_aux_writer_origins_t *origins, uint16_t start,
    uint16_t initial, uint16_t *out) {
  memset(out, 0, graph->point_count * sizeof(*out));
  out[start] = SHELL_FLOW_AUX_ALIAS_REACHED | initial;
  if (schedule->acyclic) {
    for (uint16_t j = 0; j < schedule->order.count; ++j)
      flow_aux_alias_step(graph, edits, schedule->order.points[j], out, origins,
                          NULL);
  } else {
    flow_scheduled_work_t work;
    flow_scheduled_work_start(&work, graph->point_count, start,
                              &schedule->components);
    for (uint16_t at; (at = flow_scheduled_next(&work)) != SHELL_FLOW_NO_POINT;)
      flow_aux_alias_step(graph, edits, at, out, origins, &work);
  }
}

void shell_flow_parent_aux_aliases(const shell_flow_graph_t *graph,
                                   const shell_flow_schedule_t *schedule,
                                   const shell_flow_aux_edit_index_t *edits,
                                   uint16_t start, uint8_t fd, uint16_t *out) {
  flow_aux_alias_index(graph, schedule, edits, NULL, start,
                       (uint16_t)(1u << (fd - 3u)), out);
}

void shell_flow_parent_aux_writers(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const shell_flow_aux_edit_index_t *edits,
    const shell_flow_aux_writer_origins_t *origins, uint16_t *out) {
  flow_aux_alias_index(graph, schedule, edits, origins, SHELL_FLOW_ENTRY_ID, 0,
                       out);
}

typedef struct {
  uint16_t *single;
  uint32_t *pair;
  const uint16_t *labels;
} flow_origin_view_t;

/* A small complete set, not a witness sample. Zero means no arrival;
 * TOP means incomplete (e.g. a third distinct origin). */
static uint32_t flow_origin_pair_merge(uint32_t before, uint32_t after) {
  if (!before || before == after)
    return after;
  if (!after)
    return before;
  if (before == UINT32_MAX || after == UINT32_MAX)
    return UINT32_MAX;
  for (; after; after >>= 16u) {
    unsigned candidate = (uint16_t)after;
    unsigned a = (uint16_t)before, b = before >> 16u;
    if (candidate == a || candidate == b)
      continue;
    if (b)
      return UINT32_MAX;
    before = candidate < a ? ((uint32_t)a << 16u) | candidate
                           : ((uint32_t)candidate << 16u) | a;
  }
  return before;
}

static SHELL_NONNULL(1, 3) void flow_barrier_origin_step(
    const shell_flow_graph_t *graph, uint16_t at,
    const shell_flow_point_set_t *barriers, flow_origin_view_t view,
    flow_scheduled_work_t *work) {
  bool reset = shell_flow_point_contains(barriers, at);
  shell_flow_adjacency_t next = shell_flow_outgoing(graph, at);
  if (view.pair) {
    uint32_t after = view.pair[at];
    if (reset) {
      uint16_t id = view.labels ? view.labels[at] : at;
      after = id >= SHELL_FLOW_MIXED_ORIGIN ? UINT32_MAX : (uint32_t)id + 1u;
    }
    for (uint16_t j = 0; j < next.count; ++j) {
      uint16_t to = next.points[j];
      uint32_t before = view.pair[to];
      uint32_t merged = flow_origin_pair_merge(before, after);
      if (before != merged) {
        view.pair[to] = merged;
        if (work)
          flow_scheduled_queue(work, to);
      }
    }
    return;
  }
  uint16_t after =
      reset ? (view.labels ? view.labels[at] : at) : view.single[at];
  for (uint16_t j = 0; j < next.count; ++j) {
    uint16_t to = next.points[j];
    uint16_t before = view.single[to];
    if (before == after || before == SHELL_FLOW_MIXED_ORIGIN)
      continue;
    view.single[to] =
        before == SHELL_FLOW_NO_POINT ? after : SHELL_FLOW_MIXED_ORIGIN;
    if (work)
      flow_scheduled_queue(work, to);
  }
}

static SHELL_NONNULL(1, 2, 4) void flow_origin_index(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    uint16_t start, const shell_flow_point_set_t *barriers,
    flow_origin_view_t view) {
  _Static_assert(SHELL_FLOW_MAX_POINTS < SHELL_FLOW_MIXED_ORIGIN,
                 "barrier origin sentinels must not alias a point");
  if (view.pair) {
    memset(view.pair, 0, graph->point_count * sizeof(*view.pair));
    view.pair[start] = view.labels ? UINT32_MAX : (uint32_t)start + 1u;
  } else {
    memset(view.single, 0xff, graph->point_count * sizeof(*view.single));
    view.single[start] = view.labels ? SHELL_FLOW_MIXED_ORIGIN : start;
  }
  if (schedule->acyclic) {
    for (uint16_t j = 0; j < schedule->order.count; ++j)
      flow_barrier_origin_step(graph, schedule->order.points[j], barriers, view,
                               NULL);
  } else {
    flow_scheduled_work_t work;
    flow_scheduled_work_start(&work, SHELL_FLOW_MAX_POINTS, start,
                              &schedule->components);
    for (uint16_t at; (at = flow_scheduled_next(&work)) != SHELL_FLOW_NO_POINT;)
      flow_barrier_origin_step(graph, at, barriers, view, &work);
  }
}

static SHELL_NONNULL(1, 2, 4, 5) void flow_barrier_index(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    uint16_t start, const shell_flow_point_set_t *barriers, uint16_t *origins,
    const uint16_t *labels) {
  flow_origin_index(graph, schedule, start, barriers,
                    (flow_origin_view_t){.single = origins, .labels = labels});
}

void shell_flow_barrier_origin_cover_index(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    uint16_t start, const shell_flow_point_set_t *barriers, uint32_t *origins) {
  flow_origin_index(graph, schedule, start, barriers,
                    (flow_origin_view_t){.pair = origins});
}

void shell_flow_barrier_origin_index(const shell_flow_graph_t *graph,
                                     const shell_flow_schedule_t *schedule,
                                     uint16_t start,
                                     const shell_flow_point_set_t *barriers,
                                     uint16_t *origins) {
  flow_barrier_index(graph, schedule, start, barriers, origins, NULL);
}

void shell_flow_exit_trap_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_command_index_t *commands,
    shell_flow_exit_trap_index_t *out) {
  memset(out, 0, sizeof *out);
  shell_flow_point_set_t barriers = {0};
  uint16_t labels[SHELL_FLOW_MAX_POINTS], origins[SHELL_FLOW_MAX_POINTS];
  shell_flow_point_insert(&barriers, SHELL_FLOW_ENTRY_ID);
  labels[SHELL_FLOW_ENTRY_ID] = SHELL_DEP_EXIT_TRAP_DEFAULT;
  for (uint16_t at = 0; at < flow->point_count; ++at) {
    const shell_flow_point_t *point = &flow->points[at];
    if (point->owner >= dep->node_count)
      continue;
    const shell_dep_node_t *node = &dep->nodes[point->owner];
    const shell_dep_cmd_t *cmd =
        node->type == SHELL_NODE_CMD ? &node->cmd : NULL;
    if ((cmd && (cmd->group_kinds & SHELL_GROUP_SUBSHELL)) ||
        (node->type == SHELL_NODE_GROUP &&
         node->group.kind == SHELL_GROUP_SUBSHELL))
      continue; /* A forked edit cannot change the parent disposition. */
    uint16_t label = SHELL_FLOW_MIXED_ORIGIN;
    switch ((shell_flow_point_kind_t)point->kind) {
    case SHELL_FLOW_INVOKE:
      if (!cmd || shell_dep_job_analysis_preserves_parent(cmd))
        continue;
      break;
    case SHELL_FLOW_RETURN_SUCCESS:
      if (!cmd || shell_dep_pipeline_invocation(cmd))
        continue;
      label = (uint16_t)shell_dep_exit_trap_edit(cmd);
      if (!label)
        continue;
      break;
    case SHELL_FLOW_SCOPE_ENTRY:
    case SHELL_FLOW_SCOPE_RESTORE:
    case SHELL_FLOW_PIPELINE_STATUS:
      break;
    default:
      continue;
    }
    shell_flow_point_insert(&barriers, at);
    labels[at] = label;
  }
  flow_barrier_index(flow, schedule, SHELL_FLOW_ENTRY_ID, &barriers, origins,
                     labels);
  for (uint16_t j = 0; j < commands->invocation_count; ++j) {
    uint16_t at = commands->invocation[j];
    uint8_t owner = flow->points[at].owner;
    const shell_dep_cmd_t *cmd = &dep->nodes[owner].cmd;
    uint8_t value = SHELL_DEP_EXIT_TRAP_UNPROVED;
    if (!(cmd->group_kinds & SHELL_GROUP_SUBSHELL) &&
        !shell_dep_pipeline_invocation(cmd) &&
        (origins[at] == SHELL_DEP_EXIT_TRAP_DEFAULT ||
         origins[at] == SHELL_DEP_EXIT_TRAP_IGNORED))
      value = (uint8_t)origins[at];
    out->before[owner] = value;
  }
}

typedef struct {
  const char *pattern, *subject;
  uint16_t pattern_length, subject_length;
  uint16_t representative;
  uint8_t owner;
} flow_capture_key_t;

static int flow_capture_compare(const void *left, const void *right) {
  const flow_capture_key_t *a = left, *b = right;
  if (a->pattern_length != b->pattern_length)
    return (int)a->pattern_length - (int)b->pattern_length;
  if (a->subject_length != b->subject_length)
    return (int)a->subject_length - (int)b->subject_length;
  int order = memcmp(a->pattern, b->pattern, a->pattern_length);
  return order ? order : memcmp(a->subject, b->subject, a->subject_length);
}

static SHELL_NONNULL(1, 2, 3, 4) void flow_capture_agreement_labels(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_point_set_t *barriers, uint16_t *labels) {
  flow_capture_key_t keys[SHELL_DEP_MAX_NODES];
  uint16_t representatives[SHELL_DEP_MAX_NODES];
  shell_flow_owner_set_t included = {0};
  size_t count = 0;
  memset(representatives, 0xff, dep->node_count * sizeof(*representatives));
  for (uint16_t at = 0; at < flow->point_count; ++at) {
    labels[at] = at;
    const shell_flow_point_t *point = &flow->points[at];
    if (point->kind != SHELL_FLOW_PREDICATE ||
        point->owner >= dep->node_count ||
        !shell_flow_point_contains(barriers, at) ||
        shell_flow_owner_contains(&included, point->owner))
      continue;
    const shell_dep_cmd_t *cmd = &dep->nodes[point->owner].cmd;
    const char *subject;
    size_t subject_length;
    if (!shell_dep_decimal_capture_subject(cmd, &subject, &subject_length))
      continue;
    const char *bytes;
    size_t length;
    /* Do not combine missing registers or any opaque operation. Exact
     * known matching source and decoded subject determine both slots. */
    if (shell_dep_decimal_capture_slot(cmd, 0u, &bytes, &length) !=
        SHELL_DEP_CAPTURE_SET)
      continue;
    shell_flow_owner_insert(&included, point->owner);
    keys[count++] = (flow_capture_key_t){
        .pattern = cmd->conditional_operands[1],
        .subject = subject,
        .pattern_length = cmd->conditional_operand_lengths[1],
        .subject_length = (uint16_t)subject_length,
        .representative = at,
        .owner = point->owner};
  }
  if (!count)
    return;
  qsort(keys, count, sizeof keys[0], flow_capture_compare);
  for (size_t first = 0, end; first < count; first = end) {
    uint16_t at = keys[first].representative;
    for (end = first + 1u;
         end < count && !flow_capture_compare(&keys[first], &keys[end]); ++end)
      if (keys[end].representative < at)
        at = keys[end].representative;
    for (size_t j = first; j < end; ++j)
      representatives[keys[j].owner] = at;
  }
  for (uint16_t at = 0; at < flow->point_count; ++at) {
    const shell_flow_point_t *point = &flow->points[at];
    if (point->kind == SHELL_FLOW_PREDICATE && point->owner < dep->node_count &&
        shell_flow_point_contains(barriers, at) &&
        representatives[point->owner] != SHELL_FLOW_NO_POINT)
      labels[at] = representatives[point->owner];
  }
}

static SHELL_NONNULL(1, 2, 3, 5) void flow_decimal_capture_origins(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule, uint16_t *labels,
    uint16_t *origins) {
  shell_flow_point_set_t barriers = {0}, isolated = {0};
  for (uint16_t at = 0; at < flow->point_count; ++at) {
    const shell_flow_point_t *point = &flow->points[at];
    const shell_dep_node_t *node =
        point->owner < dep->node_count ? &dep->nodes[point->owner] : NULL;
    const shell_dep_cmd_t *cmd =
        node && node->type == SHELL_NODE_CMD ? &node->cmd : NULL;
    if (cmd && (cmd->group_kinds & SHELL_GROUP_SUBSHELL)) {
      /* Fork-local effects cannot clobber the parent register. Do not
       * project the parent's origin onto a consumer in that child. */
      shell_flow_point_insert(&isolated, at);
      continue;
    }
    switch ((shell_flow_point_kind_t)point->kind) {
    case SHELL_FLOW_INVOKE:
      if (cmd &&
          shell_dep_job_analysis_preserves_scalar(cmd, "BASH_REMATCH", 12u))
        continue;
      break;
    case SHELL_FLOW_PREDICATE:
      if (cmd &&
          (shell_dep_flow_passive_scalar_predicate(cmd) ||
           (cmd->kind == SHELL_COMMAND_CONDITIONAL &&
            cmd->conditional_predicate >= SHELL_CONDITIONAL_STRING_NONEMPTY &&
            cmd->conditional_predicate <= SHELL_CONDITIONAL_PATTERN_NOT_MATCH &&
            !cmd->conditional_unresolved &&
            !cmd->conditional_arithmetic_unresolved)))
        continue;
      break;
    case SHELL_FLOW_SCOPE_ENTRY:
    case SHELL_FLOW_SCOPE_RESTORE:
      if (node && node->type == SHELL_NODE_GROUP &&
          node->group.kind == SHELL_GROUP_SUBSHELL)
        continue;
      break;
    case SHELL_FLOW_FILE_SETUP:
    case SHELL_FLOW_PIPELINE_STATUS:
      break;
    default:
      continue;
    }
    shell_flow_point_insert(&barriers, at);
  }
  if (labels)
    flow_capture_agreement_labels(dep, flow, &barriers, labels);
  flow_barrier_index(flow, schedule, SHELL_FLOW_ENTRY_ID, &barriers, origins,
                     labels);
  for (uint16_t at = 0; at < flow->point_count; ++at)
    if (shell_flow_point_contains(&isolated, at))
      origins[at] = SHELL_FLOW_MIXED_ORIGIN;
}

void shell_flow_decimal_capture_origins(const shell_dep_graph_t *dep,
                                        const shell_flow_graph_t *flow,
                                        const shell_flow_schedule_t *schedule,
                                        uint16_t *origins) {
  flow_decimal_capture_origins(dep, flow, schedule, NULL, origins);
}

void shell_flow_decimal_capture_agreement(const shell_dep_graph_t *dep,
                                          const shell_flow_graph_t *flow,
                                          const shell_flow_schedule_t *schedule,
                                          uint16_t *representatives) {
  uint16_t labels[SHELL_FLOW_MAX_POINTS];
  flow_decimal_capture_origins(dep, flow, schedule, labels, representatives);
}

/* 0–1 shortest paths need no topological assumption. Finalize a point
 * once; each directed edge can enqueue at most once from that point.
 * A ring of 2V+1 entries covers all pending updates including stale
 * duplicates without a heap or a second retained adjacency table. */
static SHELL_NONNULL(1, 3, 4) void flow_count_min_cyclic(
    const shell_flow_graph_t *graph, uint16_t start,
    const shell_flow_point_set_t *must, uint16_t *distance) {
  enum { QUEUE_SLOTS = 2u * SHELL_FLOW_MAX_POINTS + 1u };
  uint16_t deque[QUEUE_SLOTS], head = 0, tail = 1u;
  shell_flow_point_set_t final = {0};
  deque[0] = start;
  while (head != tail) {
    uint16_t at = deque[head];
    if (++head == QUEUE_SLOTS)
      head = 0;
    if (shell_flow_point_contains(&final, at))
      continue;
    shell_flow_point_insert(&final, at);
    bool costs = shell_flow_point_contains(must, at);
    uint16_t after = (uint16_t)(distance[at] + costs);
    shell_flow_adjacency_t next = shell_flow_outgoing(graph, at);
    for (uint16_t e = 0; e < next.count; ++e) {
      uint16_t to = next.points[e];
      if (distance[to] <= after)
        continue;
      distance[to] = after;
      if (costs) {
        deque[tail] = to;
        if (++tail == QUEUE_SLOTS)
          tail = 0;
      } else {
        head = head ? (uint16_t)(head - 1u) : QUEUE_SLOTS - 1u;
        deque[head] = to;
      }
    }
  }
}

static SHELL_NONNULL(1, 2, 3, 4) uint16_t
    flow_count_max_cyclic(const shell_flow_graph_t *graph,
                          const shell_flow_components_t *components,
                          const shell_flow_point_set_t *may,
                          const shell_flow_point_set_t *exits,
                          bool include_exit) {
  uint16_t incoming[SHELL_FLOW_MAX_POINTS] = {0}, maximum = 0;
  /* Components of the exact root closure are sink-first. A cycle that
   * contains an observed point can spend arbitrarily much before leaving.
   * Cycles without observations have zero marginal cost. */
  for (uint16_t c = components->count; c-- > 0u;) {
    uint16_t count = incoming[c];
    uint16_t lo = components->offsets[c], hi = components->offsets[c + 1u];
    for (uint16_t i = lo; i < hi && count != UINT16_MAX; ++i) {
      if (shell_flow_point_contains(may, components->points[i]))
        count = shell_flow_component_is_cyclic(components, c)
                    ? UINT16_MAX
                    : (uint16_t)(count + 1u);
    }
    for (uint16_t i = lo; i < hi; ++i) {
      uint16_t at = components->points[i];
      if (shell_flow_point_contains(exits, at)) {
        /* A finite component with a counted point is a singleton. An
         * observable cycle can reach this checkpoint after any number
         * of previous visits even when its final encounter is excluded. */
        uint16_t closed = count;
        if (!include_exit && closed != UINT16_MAX &&
            shell_flow_point_contains(may, at))
          --closed;
        if (maximum < closed)
          maximum = closed;
      }
      shell_flow_adjacency_t next = shell_flow_outgoing(graph, at);
      for (uint16_t e = 0; e < next.count; ++e) {
        uint16_t to = components->component[next.points[e]];
        if (to != c && incoming[to] < count)
          incoming[to] = count;
      }
    }
  }
  return maximum;
}

static SHELL_NONNULL(1, 3, 4, 5, 6, 8, 9) void flow_count_range(
    const shell_flow_graph_t *graph, uint16_t start,
    const shell_flow_schedule_t *schedule, const shell_flow_point_set_t *must,
    const shell_flow_point_set_t *may, const shell_flow_point_set_t *exits,
    bool include_exit, uint16_t *distance,
    shell_flow_visit_count_range_t *out) {
  memset(distance, 0xff, graph->point_count * sizeof distance[0]);
  distance[start] = 0;
  *out = (shell_flow_visit_count_range_t){0};
  uint16_t minimum = UINT16_MAX, maximum = 0;
  if (schedule->acyclic) {
    uint16_t upper[SHELL_FLOW_MAX_POINTS] = {0};
    for (uint16_t j = 0; j < schedule->order.count; ++j) {
      uint16_t at = schedule->order.points[j];
      uint16_t lo =
          (uint16_t)(distance[at] + shell_flow_point_contains(must, at));
      uint16_t hi = (uint16_t)(upper[at] + shell_flow_point_contains(may, at));
      if (shell_flow_point_contains(exits, at)) {
        uint16_t closed_lo = include_exit ? lo : distance[at];
        uint16_t closed_hi = include_exit ? hi : upper[at];
        if (minimum > closed_lo)
          minimum = closed_lo;
        if (maximum < closed_hi)
          maximum = closed_hi;
      }
      shell_flow_adjacency_t next = shell_flow_outgoing(graph, at);
      for (uint16_t e = 0; e < next.count; ++e) {
        uint16_t to = next.points[e];
        if (distance[to] > lo)
          distance[to] = lo;
        if (upper[to] < hi)
          upper[to] = hi;
      }
    }
  } else {
    flow_count_min_cyclic(graph, start, must, distance);
    for (uint16_t at = 0; at < graph->point_count; ++at) {
      if (!shell_flow_point_contains(exits, at) || distance[at] == UINT16_MAX)
        continue;
      uint16_t lo =
          (uint16_t)(distance[at] +
                     (include_exit && shell_flow_point_contains(must, at)));
      if (minimum > lo)
        minimum = lo;
    }
    if (minimum != UINT16_MAX)
      maximum = flow_count_max_cyclic(graph, &schedule->components, may, exits,
                                      include_exit);
  }
  if (minimum != UINT16_MAX)
    *out = (shell_flow_visit_count_range_t){
        .reached = true, .minimum = minimum, .maximum = maximum};
}

void shell_flow_visit_count_range(const shell_flow_graph_t *graph,
                                  uint16_t start,
                                  const shell_flow_schedule_t *schedule,
                                  const shell_flow_point_set_t *must,
                                  const shell_flow_point_set_t *may,
                                  const shell_flow_point_set_t *exits,
                                  shell_flow_visit_count_range_t *out) {
  uint16_t distance[SHELL_FLOW_MAX_POINTS];
  flow_count_range(graph, start, schedule, must, may, exits, true, distance,
                   out);
}

void shell_flow_prefix_count_range(const shell_flow_graph_t *graph,
                                   uint16_t start,
                                   const shell_flow_schedule_t *schedule,
                                   const shell_flow_point_set_t *must,
                                   const shell_flow_point_set_t *may,
                                   const shell_flow_point_set_t *exits,
                                   shell_flow_visit_count_range_t *out) {
  uint16_t distance[SHELL_FLOW_MAX_POINTS];
  flow_count_range(graph, start, schedule, must, may, exits, false, distance,
                   out);
}

bool shell_flow_observation_trace_agrees(
    const shell_flow_graph_t *graph, uint16_t start,
    const shell_flow_schedule_t *schedule, const uint8_t *labels,
    const shell_flow_point_set_t *exits,
    const shell_flow_point_set_t *completion_live) {
  if (!shell_flow_point_contains(completion_live, start))
    return true;
  uint16_t distance[SHELL_FLOW_MAX_POINTS];
  shell_flow_point_set_t observed = {0};
  for (uint16_t at = 0; at < graph->point_count; ++at)
    if (labels[at] && shell_flow_point_contains(completion_live, at))
      shell_flow_point_insert(&observed, at);
  shell_flow_visit_count_range_t range;
  flow_count_range(graph, start, schedule, &observed, &observed, exits, true,
                   distance, &range);
  if (!range.reached)
    return true;
  if (range.minimum != range.maximum || range.maximum == UINT16_MAX)
    return false;
  /* An observable point on a complete walk cannot occur at two different
   * ordinals: following any shared suffix would then produce exit traces
   * of different lengths. The shared minimum prefix count is therefore
   * its unique ordinal. Compare the label for each reached ordinal. */
  uint8_t ordinal[SHELL_FLOW_MAX_POINTS] = {0};
  for (uint16_t at = 0; at < graph->point_count; ++at)
    if (distance[at] != UINT16_MAX &&
        shell_flow_point_contains(&observed, at)) {
      uint16_t i = distance[at];
      if (ordinal[i] && ordinal[i] != labels[at])
        return false;
      ordinal[i] = labels[at];
    }
  return true;
}

typedef struct {
  uint64_t parent, worker, latest;
} flow_time_prefix_t;

static uint64_t flow_time_add(uint64_t base, uint32_t units) {
  /* All finite sums fit by the graph-size contract. UINT64_MAX denotes an
   * observable arbitrarily long walk in the estimated model. */
  return base == UINT64_MAX ? base : base + units;
}

static flow_time_prefix_t flow_time_step(flow_time_prefix_t now,
                                         shell_flow_time_event_t event) {
  switch (event.kind) {
  case SHELL_FLOW_TIME_FOREGROUND:
    now.parent = flow_time_add(now.parent, event.units);
    break;
  case SHELL_FLOW_TIME_LAUNCH: {
    now.latest = flow_time_add(now.parent, event.units);
    if (now.latest > now.worker)
      now.worker = now.latest;
    break;
  }
  case SHELL_FLOW_TIME_JOIN_PAIR:
  case SHELL_FLOW_TIME_JOIN_NAMED: /* Fallback without a proved earlier point.
                                    */
  case SHELL_FLOW_TIME_JOIN_ALL:
    if (now.worker > now.parent)
      now.parent = now.worker;
    break;
  case SHELL_FLOW_TIME_JOIN_LATEST:
    if (now.latest > now.parent)
      now.parent = now.latest;
    break;
  case SHELL_FLOW_TIME_NONE:
    break;
  }
  return now;
}

static inline SHELL_NONNULL(2) void flow_time_merge(flow_time_prefix_t now,
                                                    flow_time_prefix_t *to) {
  if (now.parent > to->parent)
    to->parent = now.parent;
  if (now.worker > to->worker)
    to->worker = now.worker;
  if (now.latest > to->latest)
    to->latest = now.latest;
}

static inline SHELL_NONNULL(1, 2) void flow_time_observe(
    const shell_flow_point_set_t *observed, shell_flow_time_bound_t *bound,
    uint16_t at, flow_time_prefix_t now, bool parent_only) {
  if (shell_flow_point_contains(observed, at)) {
    uint64_t completion =
        parent_only || now.parent > now.worker ? now.parent : now.worker;
    if (bound->point == SHELL_FLOW_NO_POINT || completion > bound->units)
      *bound = (shell_flow_time_bound_t){completion, at};
  }
}

static SHELL_NONNULL(1, 2, 3, 4) shell_flow_time_bound_t
    flow_time_bound_ordered(const shell_flow_graph_t *graph,
                            const shell_flow_order_t *order,
                            const shell_flow_time_event_t *events,
                            const shell_flow_point_set_t *observed,
                            bool parent_only) {
  flow_time_prefix_t incoming[SHELL_FLOW_MAX_POINTS];
  memset(incoming, 0, graph->point_count * sizeof(*incoming));
  shell_flow_time_bound_t bound = {0, SHELL_FLOW_NO_POINT};
  shell_flow_point_set_t projected_launches = {0};
  for (uint16_t i = 0; i < order->count; ++i) {
    uint16_t at = order->points[i];
    shell_flow_time_event_t event = events[at];
    flow_time_prefix_t now = incoming[at];
    uint16_t a = (uint16_t)event.units;
    uint16_t b = event.kind == SHELL_FLOW_TIME_JOIN_PAIR
                     ? (uint16_t)(event.units >> 16u)
                     : a;
    if (((event.kind == SHELL_FLOW_TIME_JOIN_NAMED &&
          event.units <= UINT16_MAX) ||
         event.kind == SHELL_FLOW_TIME_JOIN_PAIR) &&
        a < graph->point_count && b < graph->point_count &&
        shell_flow_point_contains(&projected_launches, a) &&
        shell_flow_point_contains(&projected_launches, b)) {
      /* Reuse the already retained incoming row for each exact candidate.
       * The later completion bounds the wait without asserting which won. */
      uint64_t first = flow_time_add(incoming[a].parent, events[a].units);
      uint64_t second = flow_time_add(incoming[b].parent, events[b].units);
      uint64_t completion = first > second ? first : second;
      if (completion > now.parent)
        now.parent = completion;
    } else {
      now = flow_time_step(now, event);
    }
    if (event.kind == SHELL_FLOW_TIME_LAUNCH)
      shell_flow_point_insert(&projected_launches, at);
    flow_time_observe(observed, &bound, at, now, parent_only);
    /* Each max-plus transfer commutes with the lane-wise maximum. */
    shell_flow_adjacency_t next = shell_flow_outgoing(graph, at);
    for (uint16_t j = 0; j < next.count; ++j)
      flow_time_merge(now, &incoming[next.points[j]]);
  }
  return bound;
}

shell_flow_time_bound_t
shell_flow_time_bound_ordered(const shell_flow_graph_t *graph,
                              const shell_flow_order_t *order,
                              const shell_flow_time_event_t *events,
                              const shell_flow_point_set_t *observed) {
  return flow_time_bound_ordered(graph, order, events, observed, false);
}

/* Every event in an SCC can be revisited before every exit edge.
 * Parent time can grow only via a positive foreground event or by folding
 * a positive independent launch back into the parent at a join. Otherwise
 * a join can lift the parent to the incoming completion once, and launches
 * contribute only the largest duration at that unchanged parent time. */
static SHELL_NONNULL(1, 4) flow_time_prefix_t
    flow_time_component_close(const uint16_t *points, uint16_t count,
                              flow_time_prefix_t prefix,
                              const shell_flow_time_event_t *events) {
  uint32_t longest = 0;
  bool launch = false, join = false;
  for (uint16_t i = 0; i < count; ++i) {
    shell_flow_time_event_t event = events[points[i]];
    if (event.kind == SHELL_FLOW_TIME_FOREGROUND && event.units) {
      prefix.parent = UINT64_MAX;
      break;
    }
    if (event.kind == SHELL_FLOW_TIME_LAUNCH) {
      launch = true;
      if (event.units > longest)
        longest = event.units;
    }
    join |= event.kind == SHELL_FLOW_TIME_JOIN_ALL ||
            event.kind == SHELL_FLOW_TIME_JOIN_LATEST ||
            event.kind == SHELL_FLOW_TIME_JOIN_NAMED ||
            event.kind == SHELL_FLOW_TIME_JOIN_PAIR;
  }
  if (join && longest)
    prefix.parent = UINT64_MAX;
  else if (join && prefix.worker > prefix.parent)
    prefix.parent = prefix.worker;
  if (launch) {
    uint64_t completion = flow_time_add(prefix.parent, longest);
    if (completion > prefix.worker)
      prefix.worker = completion;
  }
  return prefix;
}

static SHELL_NONNULL(1, 2, 3, 4) shell_flow_time_bound_t
    flow_time_bound(const shell_flow_graph_t *graph,
                    const shell_flow_schedule_t *schedule,
                    const shell_flow_time_event_t *events,
                    const shell_flow_point_set_t *observed, bool parent_only) {
  if (schedule->acyclic)
    return flow_time_bound_ordered(graph, &schedule->order, events, observed,
                                   parent_only);
  const shell_flow_components_t *components = &schedule->components;
  flow_time_prefix_t incoming[SHELL_FLOW_MAX_POINTS];
  memset(incoming, 0, components->count * sizeof(*incoming));
  shell_flow_time_bound_t bound = {0, SHELL_FLOW_NO_POINT};
  for (uint16_t c = components->count; c-- > 0u;) {
    uint16_t first = components->offsets[c], last = components->offsets[c + 1u];
    flow_time_prefix_t now = incoming[c];
    if (shell_flow_component_is_cyclic(components, c))
      now = flow_time_component_close(components->points + first,
                                      (uint16_t)(last - first), now, events);
    else {
      shell_flow_time_event_t event = events[components->points[first]];
      if (event.kind == SHELL_FLOW_TIME_JOIN_LATEST)
        event.kind = SHELL_FLOW_TIME_JOIN_ALL;
      now = flow_time_step(now, event);
    }
    for (uint16_t i = first; i < last; ++i) {
      uint16_t at = components->points[i];
      flow_time_observe(observed, &bound, at, now, parent_only);
      shell_flow_adjacency_t next = shell_flow_outgoing(graph, at);
      for (uint16_t j = 0; j < next.count; ++j) {
        uint16_t to = components->component[next.points[j]];
        if (to != c)
          flow_time_merge(now, &incoming[to]);
      }
    }
  }
  return bound;
}

shell_flow_time_bound_t
shell_flow_time_bound(const shell_flow_graph_t *graph,
                      const shell_flow_schedule_t *schedule,
                      const shell_flow_time_event_t *events,
                      const shell_flow_point_set_t *observed) {
  return flow_time_bound(graph, schedule, events, observed, false);
}

shell_flow_time_bound_t
shell_flow_time_bound_parent(const shell_flow_graph_t *graph,
                             const shell_flow_schedule_t *schedule,
                             const shell_flow_time_event_t *events,
                             const shell_flow_point_set_t *observed) {
  return flow_time_bound(graph, schedule, events, observed, true);
}

static uint32_t flow_umask_copy(uint32_t effect, uint32_t before) {
  uint32_t after = 0;
  bool executable =
      ((before >> SHELL_DEP_UMASK_CLEAR_SHIFT) & SHELL_UMASK_EXEC_BITS) != 0;
  bool no_exec = (before & SHELL_UMASK_EXEC_BITS) == SHELL_UMASK_EXEC_BITS;
  for (unsigned i = 0; i < SHELL_UMASK_BIT_COUNT;
       ++i, effect >>= SHELL_UMASK_SELECTOR_BITS) {
    unsigned selector = effect & SHELL_UMASK_SELECTOR_MASK;
    if (selector == SHELL_UMASK_CLEAR_IF_EXEC ||
        selector == SHELL_UMASK_SET_IF_EXEC) {
      if (!executable && !no_exec)
        continue;
      selector = executable == (selector == SHELL_UMASK_SET_IF_EXEC)
                     ? SHELL_UMASK_FORCE_SET
                     : SHELL_UMASK_FORCE_CLEAR;
    }
    if (selector == SHELL_UMASK_FORCE_SET) {
      after |= UINT32_C(1) << i;
    } else if (selector == SHELL_UMASK_FORCE_CLEAR) {
      after |= UINT32_C(1) << (i + SHELL_DEP_UMASK_CLEAR_SHIFT);
    } else {
      unsigned src = selector == SHELL_UMASK_KEEP
                         ? i
                         : (selector - SHELL_UMASK_FROM_OTHER) *
                                   SHELL_UMASK_PERMISSION_BITS +
                               i % SHELL_UMASK_PERMISSION_BITS;
      uint32_t lanes =
          UINT32_C(1) | (UINT32_C(1) << SHELL_DEP_UMASK_CLEAR_SHIFT);
      after |= ((before >> src) & lanes) << i;
    }
  }
  return after;
}

static inline uint32_t flow_umask_after(const shell_dep_graph_t *dep,
                                        const shell_flow_point_t *point,
                                        uint32_t before) {
  if (point->kind != SHELL_FLOW_INVOKE &&
      point->kind != SHELL_FLOW_RETURN_SUCCESS &&
      point->kind != SHELL_FLOW_RETURN_FAILURE)
    return before;
  uint32_t effect = dep->nodes[point->owner].cmd.status_umask;
  if (point->kind == SHELL_FLOW_INVOKE)
    return effect == SHELL_DEP_UMASK_UNKNOWN ? 0 : before;
  if (point->kind == SHELL_FLOW_RETURN_FAILURE &&
      !(effect & SHELL_DEP_UMASK_REPORT))
    return before;
  effect &= ~((uint32_t)SHELL_DEP_UMASK_REPORT);
  return shell_umask_transfer_bits(effect, before);
}
uint32_t shell_umask_transfer_bits(uint32_t effect, uint32_t before) {
  if (effect < SHELL_DEP_UMASK_TRANSFER)
    return before;
  if (effect & SHELL_DEP_UMASK_COPY)
    return flow_umask_copy(effect, before);
  /* Transfer payload and point state use identical set/clear lanes. */
  uint32_t forced = effect ^ SHELL_DEP_UMASK_TRANSFER;
  uint32_t changed = forced | (forced >> SHELL_DEP_UMASK_CLEAR_SHIFT);
  return (before & ~(changed | (changed << SHELL_DEP_UMASK_CLEAR_SHIFT))) |
         forced;
}

/* A restore depends on the saved state even when a local setter masks
 * an update on its body path. Do not schedule an unreached return. */
static inline SHELL_NONNULL(1) void flow_scope_requeue(
    flow_scheduled_work_t *work, uint16_t at, bool yes, bool no) {
  if (yes)
    flow_scheduled_queue(work, at + SHELL_FLOW_SCOPE_SUCCESS_OFFSET);
  if (no)
    flow_scheduled_queue(work, at + SHELL_FLOW_SCOPE_FAILURE_OFFSET);
}

void shell_flow_wait_termination_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_command_index_t *commands,
    shell_flow_wait_termination_index_t *out) {
  *out = (shell_flow_wait_termination_index_t){0};
  uint8_t wait[SHELL_DEP_MAX_NODES] = {0};
  for (uint16_t j = 0; j < commands->invocation_count; ++j) {
    uint16_t at = commands->invocation[j];
    uint8_t owner = flow->points[at].owner;
    const shell_dep_cmd_t *cmd = &dep->nodes[owner].cmd;
    enum { OPAQUE = UINT8_MAX };
    wait[owner] = shell_dep_job_analysis_preserves_parent(cmd)
                      ? (uint8_t)shell_dep_wait_termination_profile(
                            cmd, dep->entry_fixed_no_monitor)
                      : OPAQUE;
    if (wait[owner] == OPAQUE)
      shell_flow_point_insert(&out->may_have_retired, at);
  }
  for (uint16_t j = 0; j < commands->success_count; ++j) {
    uint16_t at = commands->success[j];
    uint8_t kind = wait[flow->points[at].owner];
    if (kind == SHELL_DEP_WAIT_ALL_TERMINATION)
      shell_flow_point_insert(&out->all_success, at);
    else if (kind == SHELL_DEP_WAIT_LAST_TERMINATION)
      shell_flow_point_insert(&out->last_success, at);
    else if (kind == SHELL_DEP_WAIT_OTHER ||
             kind == SHELL_DEP_WAIT_SAVED_TERMINATION) {
      shell_flow_point_insert(&out->may_have_retired, at);
      if (kind == SHELL_DEP_WAIT_SAVED_TERMINATION)
        shell_flow_point_insert(&out->saved_success, at);
    }
  }
  for (uint16_t j = 0; j < commands->failure_count; ++j) {
    uint16_t at = commands->failure[j];
    unsigned kind = wait[flow->points[at].owner];
    if (kind != SHELL_DEP_WAIT_NOT_OWNING && kind != SHELL_DEP_WAIT_REJECTED)
      shell_flow_point_insert(&out->may_have_retired, at);
  }
}

static SHELL_NONNULL(1) uint8_t
    flow_launch_cohort_root(uint8_t *parent, uint8_t owner) {
  while (parent[owner] != owner) {
    parent[owner] = parent[parent[owner]];
    owner = parent[owner];
  }
  return owner;
}

static SHELL_NONNULL(1, 2, 3) void flow_launch_cohort_join(uint8_t *parent,
                                                           uint8_t *rank,
                                                           unsigned *components,
                                                           uint8_t left,
                                                           uint8_t right) {
  left = flow_launch_cohort_root(parent, left);
  right = flow_launch_cohort_root(parent, right);
  if (left == right)
    return;
  if (rank[left] < rank[right]) {
    uint8_t swap = left;
    left = right;
    right = swap;
  }
  parent[right] = left;
  rank[left] += rank[left] == rank[right];
  --*components;
}

/* On a cyclic topology an arrival at an already seen live point only
 * connects its representative to the one already propagated. No outgoing
 * edge needs to be revisited: both representatives now name one component. */
static SHELL_NONNULL(1, 2, 3, 5) unsigned flow_cyclic_launch_cohorts(
    const shell_flow_graph_t *flow, const shell_flow_schedule_t *schedule,
    const shell_flow_owner_set_t *selected, const shell_flow_point_set_t *cuts,
    uint8_t cohort[SHELL_DEP_MAX_NODES]) {
  uint16_t root[SHELL_DEP_MAX_NODES], todo[SHELL_FLOW_MAX_POINTS];
  uint8_t incoming[SHELL_FLOW_MAX_POINTS];
  memset(incoming, SHELL_FLOW_NO_OWNER, flow->point_count);
  uint8_t rank[SHELL_DEP_MAX_NODES] = {0};
  uint16_t count = 0u;
  shell_flow_point_set_t reached = {0}, live;
  shell_flow_owner_set_t seen = {0};
  for (uint16_t at = 0u; at < flow->point_count; ++at) {
    if (schedule->components.component[at] == SHELL_FLOW_NO_POINT)
      continue;
    shell_flow_point_insert(&reached, at);
    const shell_flow_point_t *point = &flow->points[at];
    if (point->kind != SHELL_FLOW_ASYNC_LAUNCH ||
        !shell_flow_owner_contains(selected, point->owner))
      continue;
    if (shell_flow_owner_contains(&seen, point->owner))
      return 0u;
    shell_flow_owner_insert(&seen, point->owner);
    incoming[at] = cohort[point->owner] = point->owner;
    root[count] = todo[count] = at;
    ++count;
  }
  if (!count || memcmp(&seen, selected, sizeof seen))
    return 0u;
  shell_flow_reverse_t reverse;
  shell_flow_reverse_build_within(flow, &reached, &reverse);
  if (cuts) {
    const shell_flow_edge_cuts_t edges = {.edge = {*cuts, *cuts}};
    shell_flow_reverse_edge_cut_index(flow, &reverse, root, count, &edges,
                                      &live);
  } else {
    shell_flow_reverse_index(flow, &reverse, root, count, &live);
  }
  uint16_t end = count;
  unsigned components = count;
  for (uint16_t i = 0; i < end; ++i) {
    uint16_t at = todo[i];
    if (cuts && shell_flow_point_contains(cuts, at))
      continue;
    shell_flow_adjacency_t next = shell_flow_outgoing(flow, at);
    for (uint16_t j = 0u; j < next.count; ++j) {
      uint16_t to = next.points[j];
      if (!shell_flow_point_contains(&live, to))
        continue;
      if (incoming[to] == SHELL_FLOW_NO_OWNER) {
        incoming[to] = incoming[at];
        todo[end++] = to;
      } else {
        flow_launch_cohort_join(cohort, rank, &components, incoming[to],
                                incoming[at]);
      }
    }
  }
  for (uint16_t i = 0; i < count; ++i) {
    uint8_t owner = flow->points[root[i]].owner;
    cohort[owner] = flow_launch_cohort_root(cohort, owner);
  }
  return components;
}

unsigned shell_flow_parent_launch_cohorts(
    const shell_flow_graph_t *flow, const shell_flow_schedule_t *schedule,
    const shell_flow_owner_set_t *selected, const shell_flow_point_set_t *cuts,
    uint8_t cohort[SHELL_DEP_MAX_NODES]) {
  if (!schedule->acyclic)
    return flow_cyclic_launch_cohorts(flow, schedule, selected, cuts, cohort);
  shell_flow_point_set_t live = {0};
  uint8_t incoming[SHELL_FLOW_MAX_POINTS];
  memset(incoming, SHELL_FLOW_NO_OWNER, flow->point_count);
  uint8_t rank[SHELL_DEP_MAX_NODES] = {0};
  shell_flow_owner_set_t seen = {0};
  const shell_flow_order_t *order = &schedule->order;
  unsigned components = 0u;
  for (uint16_t i = order->count; i > 0u; --i) {
    uint16_t at = order->points[i - 1u];
    const shell_flow_point_t *point = &flow->points[at];
    if (point->kind == SHELL_FLOW_ASYNC_LAUNCH &&
        shell_flow_owner_contains(selected, point->owner)) {
      if (shell_flow_owner_contains(&seen, point->owner))
        return 0u;
      shell_flow_owner_insert(&seen, point->owner);
      shell_flow_point_insert(&live, at);
      cohort[point->owner] = point->owner;
      ++components;
      continue;
    }
    if (cuts && shell_flow_point_contains(cuts, at))
      continue;
    shell_flow_adjacency_t next = shell_flow_outgoing(flow, at);
    for (uint16_t j = 0; j < next.count; ++j)
      if (shell_flow_point_contains(&live, next.points[j])) {
        shell_flow_point_insert(&live, at);
        break;
      }
  }
  if (memcmp(&seen, selected, sizeof seen))
    return 0u;
  for (uint16_t i = 0u; i < order->count; ++i) {
    uint16_t at = order->points[i];
    if (!shell_flow_point_contains(&live, at))
      continue;
    const shell_flow_point_t *point = &flow->points[at];
    uint8_t from = incoming[at];
    if (point->kind == SHELL_FLOW_ASYNC_LAUNCH &&
        shell_flow_owner_contains(selected, point->owner)) {
      if (from != SHELL_FLOW_NO_OWNER)
        flow_launch_cohort_join(cohort, rank, &components, from, point->owner);
      from = point->owner;
    }
    if (from == SHELL_FLOW_NO_OWNER)
      continue;
    /* A live merge has a common later selected launch. Every incoming
     * source can share a walk with that suffix, so they are connected
     * even if their own preceding branches are mutually exclusive. */
    if (cuts && shell_flow_point_contains(cuts, at))
      continue;
    shell_flow_adjacency_t next = shell_flow_outgoing(flow, at);
    for (uint16_t j = 0; j < next.count; ++j) {
      uint16_t to = next.points[j];
      if (!shell_flow_point_contains(&live, to))
        continue;
      if (incoming[to] == SHELL_FLOW_NO_OWNER)
        incoming[to] = from;
      else
        flow_launch_cohort_join(cohort, rank, &components, incoming[to], from);
    }
  }
  for (uint8_t owner = shell_flow_owner_next(selected, 0u);
       owner != SHELL_FLOW_NO_OWNER;
       owner = shell_flow_owner_next(selected, (uint8_t)(owner + 1u)))
    cohort[owner] = flow_launch_cohort_root(cohort, owner);
  return components;
}

typedef struct {
  uint16_t maximum[SHELL_FLOW_MAX_POINTS];
  shell_flow_point_set_t latest_pending;
  uint64_t *named_pending; /* Only needed for marked older acyclic sources. */
  uint8_t
      *latest_source; /* Optional identity correlated with the latest fact. */
  uint8_t label[SHELL_DEP_MAX_NODES]; /* Bit index plus one. */
} pending_launch_state_t;

/* A point carries one upper bound and one must fact. Alternative routes
 * join by maximum and intersection. We may subtract one only when the
 * selected last launch is still pending on every represented history.
 * A second successful wait for that same handle cannot subtract again. */
static SHELL_NONNULL(1, 2, 4, 5, 6, 8) bool pending_launch_step(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow, uint16_t at,
    const shell_flow_owner_set_t *must, const shell_flow_owner_set_t *may,
    const shell_flow_wait_termination_index_t *waits, uint8_t limit,
    pending_launch_state_t *state, flow_scheduled_work_t *work) {
  uint16_t count = state->maximum[at];
  if (count == UINT16_MAX)
    return false;
  bool latest = shell_flow_point_contains(&state->latest_pending, at);
  uint64_t named = state->named_pending ? state->named_pending[at] : 0u;
  uint8_t latest_source = state->latest_source ? state->latest_source[at] : 0u;
  const shell_flow_point_t *point = &flow->points[at];
  if (point->kind == SHELL_FLOW_ASYNC_LAUNCH &&
      !(dep->nodes[point->owner].cmd.group_kinds & SHELL_GROUP_SUBSHELL)) {
    count += shell_flow_owner_contains(may, point->owner);
    if (count > limit)
      return true;
    latest = shell_flow_owner_contains(must, point->owner);
    latest_source = latest ? (uint8_t)(point->owner + 1u) : 0u;
    unsigned label = state->label[point->owner];
    if (state->named_pending && label) {
      uint64_t bit = UINT64_C(1) << (label - 1u);
      if (latest)
        named |= bit;
      else
        named &= ~bit;
    }
  } else if (shell_flow_point_contains(&waits->all_success, at)) {
    count = 0;
    latest = false;
    named = 0u;
  } else if (shell_flow_point_contains(&waits->last_success, at)) {
    count -= latest && count != 0u;
    latest = false;
    uint8_t launch = waits->named_launch[point->owner];
    if (launch) {
      unsigned label = state->label[launch - 1u];
      if (label)
        named &= ~(UINT64_C(1) << (label - 1u));
    } else {
      named = 0u; /* The unknown latest owner can be any retained source. */
    }
  } else if (shell_flow_point_contains(&waits->saved_success, at) &&
             waits->named_launch[point->owner]) {
    uint8_t launch = waits->named_launch[point->owner] - 1u;
    unsigned label = state->label[launch];
    if (label) {
      uint64_t bit = UINT64_C(1) << (label - 1u);
      count -= (named & bit) && count != 0u;
      named &= ~bit;
    }
    /* A resolved older wait cannot retire a separately known latest
     * launch. Without a common identity, keep the old conservative cut. */
    latest &= latest_source && latest_source != launch + 1u;
  } else if (point->kind == SHELL_FLOW_RETURN_SUCCESS &&
             shell_flow_owner_contains(&waits->pair_termination,
                                       point->owner) &&
             waits->pair_launch[0][point->owner] &&
             waits->pair_launch[1][point->owner]) {
    uint8_t a = waits->pair_launch[0][point->owner];
    uint8_t b = waits->pair_launch[1][point->owner];
    unsigned a_label = state->label[a - 1u], b_label = state->label[b - 1u];
    uint64_t first = a_label ? UINT64_C(1) << (a_label - 1u) : 0u;
    uint64_t second = b_label ? UINT64_C(1) << (b_label - 1u) : 0u;
    /* For next-job selection either candidate may win. For an ordered
     * pair only the last operand supplies the successful raw status.
     * Forget both identities after either form; a repeat cannot spend
     * an additional credit for a potentially joined operand. */
    bool ordered =
        shell_flow_owner_contains(&waits->ordered_pairs, point->owner);
    count -= (named & second) && (ordered || (named & first)) && count != 0u;
    named &= ~(first | second);
    latest &= latest_source && latest_source != a && latest_source != b;
  } else if ((point->kind == SHELL_FLOW_RETURN_FAILURE ||
              point->kind == SHELL_FLOW_RETURN_SUCCESS) &&
             shell_flow_point_contains(&waits->may_have_retired, at) &&
             waits->pair_launch[0][point->owner] &&
             waits->pair_launch[1][point->owner]) {
    /* Either or both designated jobs may have retired, depending on
     * request grammar and return cause, but no unrelated job was selected. */
    uint8_t a = waits->pair_launch[0][point->owner];
    uint8_t b = waits->pair_launch[1][point->owner];
    unsigned first = state->label[a - 1u], second = state->label[b - 1u];
    if (first)
      named &= ~(UINT64_C(1) << (first - 1u));
    if (second)
      named &= ~(UINT64_C(1) << (second - 1u));
    latest &= latest_source && latest_source != a && latest_source != b;
  } else if ((point->kind == SHELL_FLOW_RETURN_FAILURE ||
              point->kind == SHELL_FLOW_RETURN_SUCCESS) &&
             shell_flow_point_contains(&waits->may_have_retired, at) &&
             waits->named_launch[point->owner] &&
             !waits->pair_launch[0][point->owner]) {
    /* Nonzero status or a non-forced join may not certify termination.
     * Do not credit retirement, but do not invalidate a different child
     * when the same exact pre-invocation source proof is available. */
    uint8_t launch = waits->named_launch[point->owner];
    unsigned label = state->label[launch - 1u];
    if (label)
      named &= ~(UINT64_C(1) << (label - 1u));
    latest &= latest_source && latest_source != launch;
  } else if (shell_flow_point_contains(&waits->may_have_retired, at)) {
    latest = false;
    named = 0u;
  }
  if (!latest)
    latest_source = 0u;
  shell_flow_adjacency_t next = shell_flow_outgoing(flow, at);
  for (uint16_t e = 0; e < next.count; ++e) {
    uint16_t to = next.points[e];
    uint16_t old = state->maximum[to];
    bool exact = shell_flow_point_contains(&state->latest_pending, to);
    bool next_latest = latest && (old == UINT16_MAX || exact);
    uint16_t next_count = old == UINT16_MAX || old < count ? count : old;
    uint64_t old_named = state->named_pending ? state->named_pending[to] : 0u;
    uint64_t next_named = old == UINT16_MAX ? named : old_named & named;
    uint8_t old_source = state->latest_source ? state->latest_source[to] : 0u;
    uint8_t next_source =
        next_latest && (old == UINT16_MAX || old_source == latest_source)
            ? latest_source
            : 0u;
    if (old == next_count && exact == next_latest && old_named == next_named &&
        old_source == next_source)
      continue;
    state->maximum[to] = next_count;
    if (next_latest)
      shell_flow_point_insert(&state->latest_pending, to);
    else
      state->latest_pending.bits[to / 8u] &= (uint8_t)~(1u << (to % 8u));
    if (state->named_pending)
      state->named_pending[to] = next_named;
    if (state->latest_source)
      state->latest_source[to] = next_source;
    if (work)
      flow_scheduled_queue(work, to);
  }
  return false;
}

uint16_t shell_flow_pending_launch_limit(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule, const shell_flow_owner_set_t *must,
    const shell_flow_owner_set_t *may,
    const shell_flow_wait_termination_index_t *waits, uint8_t limit) {
  pending_launch_state_t state;
  state.latest_pending = (shell_flow_point_set_t){0};
  state.named_pending = NULL;
  state.latest_source = NULL;
  memset(state.label, 0, sizeof state.label);
  memset(state.maximum, 0xff, flow->point_count * sizeof state.maximum[0]);
  state.maximum[SHELL_FLOW_ENTRY_ID] = 0;
  if (schedule->acyclic) {
    unsigned used = 0;
    for (uint16_t i = 0; i < schedule->order.count && used < 64u; ++i) {
      uint16_t at = schedule->order.points[i];
      const shell_flow_point_t *point = &flow->points[at];
      if (point->kind != SHELL_FLOW_RETURN_SUCCESS ||
          shell_flow_point_contains(&waits->last_success, at))
        continue;
      uint8_t candidate[3] = {waits->named_launch[point->owner],
                              waits->pair_launch[0][point->owner],
                              waits->pair_launch[1][point->owner]};
      for (unsigned j = 0; j < 3u && used < 64u; ++j) {
        uint8_t launch = candidate[j];
        if (launch && !state.label[launch - 1u] &&
            shell_flow_owner_contains(must, (uint8_t)(launch - 1u)))
          state.label[launch - 1u] = (uint8_t)(++used);
      }
    }
    if (used) {
      state.named_pending = calloc(flow->point_count, sizeof(uint64_t));
      if (state.named_pending)
        state.latest_source = calloc(flow->point_count, sizeof(uint8_t));
    }
    /* Allocation failure loses optional credit; it cannot reduce the
     * upper bound or turn a possible crossing into a pass. */
    for (uint16_t i = 0; i < schedule->order.count; ++i) {
      uint16_t at = schedule->order.points[i];
      if (pending_launch_step(dep, flow, at, must, may, waits, limit, &state,
                              NULL)) {
        free(state.latest_source);
        free(state.named_pending);
        return at;
      }
    }
    free(state.latest_source);
    free(state.named_pending);
  } else {
    flow_scheduled_work_t work;
    flow_scheduled_work_start(&work, flow->point_count, SHELL_FLOW_ENTRY_ID,
                              &schedule->components);
    for (uint16_t at; (at = flow_scheduled_next(&work)) != SHELL_FLOW_NO_POINT;)
      if (pending_launch_step(dep, flow, at, must, may, waits, limit, &state,
                              &work))
        return at;
  }
  return SHELL_FLOW_NO_POINT;
}

/* In each lane 0 is unreachable, owner + 1 is exact, and
 * NO_OWNER includes an inherited/empty handle or distinct last launches. */
static uint8_t flow_job_join(uint8_t old, uint8_t after) {
  return !old || old == after ? after : SHELL_FLOW_NO_OWNER;
}

/* A selected scalar can demand a transitive set of saved-child copies.
 * Track no more than logarithmically many additional names and allocate
 * their histories only when this query actually discovers them. */
enum {
  FLOW_JOB_WAIT_RESULT_TOKEN = SHELL_FLOW_NO_OWNER - 1u,
  FLOW_JOB_PROTECTED_ORIGIN_TOKEN = SHELL_FLOW_NO_OWNER - 2u,
  FLOW_SCALAR_UNSET_TOKEN = SHELL_FLOW_NO_OWNER - 3u,
  FLOW_SCALAR_SET_OPAQUE_TOKEN = SHELL_FLOW_NO_OWNER - 4u,
  FLOW_SCALAR_SET_NONEMPTY_TOKEN = SHELL_FLOW_NO_OWNER - 5u,
  FLOW_SCALAR_NULLISH_TOKEN = SHELL_FLOW_NO_OWNER - 6u,
  FLOW_SCALAR_SET_EMPTY_TOKEN = SHELL_FLOW_NO_OWNER - 7u,
};
_Static_assert(SHELL_DEP_MAX_NODES < FLOW_SCALAR_SET_EMPTY_TOKEN,
               "symbolic result token is distinct from biased launch IDs");
/* Reuse the otherwise unoccupied byte-token range, never enlarge a
 * history row or fabricate a source ID. Longer known lengths still retain
 * ordinary nonempty presence when the exact bounded count cannot fit. */
enum {
  FLOW_SCALAR_BYTE_COUNT_BASE = SHELL_DEP_MAX_NODES,
  FLOW_SCALAR_BYTE_COUNT_MAX =
      FLOW_SCALAR_SET_EMPTY_TOKEN - FLOW_SCALAR_BYTE_COUNT_BASE - 1u,
};
static bool flow_scalar_byte_count_token(uint8_t token) {
  return token > FLOW_SCALAR_BYTE_COUNT_BASE &&
         token < FLOW_SCALAR_SET_EMPTY_TOKEN;
}

static SHELL_NONNULL(1, 4) bool flow_scalar_token_byte_count(
    const shell_flow_literal_scalar_catalog_t *catalog, uint8_t token,
    bool biased, size_t *count) {
  if (flow_scalar_byte_count_token(token)) {
    *count = token - FLOW_SCALAR_BYTE_COUNT_BASE;
    return true;
  }
  if (token == FLOW_SCALAR_SET_EMPTY_TOKEN) {
    *count = 0u;
    return true;
  }
  if (biased && !token)
    return false;
  const char *bytes;
  return shell_flow_literal_scalar_catalog_bytes(
      catalog, token - (biased ? 1u : 0u), &bytes, count);
}

/* A value class join can lose exact bytes while retaining an ordinary
 * set binding. Never apply this lattice to job identities or origin facts. */
static SHELL_NONNULL(1) bool flow_scalar_nonempty_token(
    const shell_flow_literal_scalar_catalog_t *catalog, uint8_t token,
    bool biased) {
  if (token == FLOW_SCALAR_SET_NONEMPTY_TOKEN ||
      flow_scalar_byte_count_token(token))
    return true;
  if (biased && !token)
    return false;
  const char *bytes;
  size_t count;
  return shell_flow_literal_scalar_catalog_bytes(
             catalog, token - (biased ? 1u : 0u), &bytes, &count) &&
         count;
}

static SHELL_NONNULL(1) bool flow_scalar_set_empty_token(
    const shell_flow_literal_scalar_catalog_t *catalog, uint8_t token,
    bool biased) {
  if (token == FLOW_SCALAR_SET_EMPTY_TOKEN)
    return true;
  if (biased && !token)
    return false;
  const char *bytes;
  size_t count;
  return shell_flow_literal_scalar_catalog_bytes(
             catalog, token - (biased ? 1u : 0u), &bytes, &count) &&
         !count;
}

static bool flow_scalar_set_token(uint8_t token, bool biased) {
  const unsigned maximum =
      biased ? SHELL_DEP_MAX_NODES : SHELL_DEP_MAX_NODES - 1u;
  return (token <= maximum && (token || !biased)) ||
         token == FLOW_SCALAR_SET_EMPTY_TOKEN ||
         token == FLOW_SCALAR_SET_NONEMPTY_TOKEN ||
         token == FLOW_SCALAR_SET_OPAQUE_TOKEN ||
         flow_scalar_byte_count_token(token);
}

static SHELL_NONNULL(1) bool flow_scalar_nullish_token(
    const shell_flow_literal_scalar_catalog_t *catalog, uint8_t token,
    bool biased) {
  return token == FLOW_SCALAR_UNSET_TOKEN ||
         token == FLOW_SCALAR_NULLISH_TOKEN ||
         flow_scalar_set_empty_token(catalog, token, biased);
}

static SHELL_NONNULL(1) uint8_t
    flow_scalar_join(const shell_flow_literal_scalar_catalog_t *catalog,
                     uint8_t old, uint8_t after, bool biased) {
  if (!old && biased)
    return after;
  if (old == after)
    return after;
  if (flow_scalar_set_empty_token(catalog, old, biased) &&
      flow_scalar_set_empty_token(catalog, after, biased))
    return FLOW_SCALAR_SET_EMPTY_TOKEN;
  if (flow_scalar_nullish_token(catalog, old, biased) &&
      flow_scalar_nullish_token(catalog, after, biased))
    return FLOW_SCALAR_NULLISH_TOKEN;
  size_t old_count, after_count;
  if (flow_scalar_token_byte_count(catalog, old, biased, &old_count) &&
      flow_scalar_token_byte_count(catalog, after, biased, &after_count) &&
      old_count == after_count && old_count > 0u &&
      old_count <= FLOW_SCALAR_BYTE_COUNT_MAX)
    return (uint8_t)(FLOW_SCALAR_BYTE_COUNT_BASE + old_count);
  if (flow_scalar_set_token(old, biased) &&
      flow_scalar_set_token(after, biased))
    return flow_scalar_nonempty_token(catalog, old, biased) &&
                   flow_scalar_nonempty_token(catalog, after, biased)
               ? FLOW_SCALAR_SET_NONEMPTY_TOKEN
               : FLOW_SCALAR_SET_OPAQUE_TOKEN;
  return SHELL_FLOW_NO_OWNER;
}

enum { FLOW_JOB_COPY_LANES = 10 };
_Static_assert(SHELL_FLOW_MAX_POINTS < (1u << FLOW_JOB_COPY_LANES),
               "job query lane budget must cover graph logarithm");
_Static_assert(FLOW_JOB_COPY_LANES + 1u <= 16u,
               "each tracked name needs its own attribute bit");
typedef struct {
  uint8_t *input;
  const char *name;
  size_t length;
} flow_job_copy_lane_t;

typedef struct {
  uint8_t last[SHELL_FLOW_MAX_POINTS];
  uint8_t *saved;       /* Optional second lane for one named scalar. */
  uint16_t *attributes; /* One bit per tracked name, on demand. */
  flow_job_copy_lane_t copy[FLOW_JOB_COPY_LANES];
  /* Optional symbolic source for an already certified raw wait result.
   * This token is not a launch owner and survives only successful copies. */
  /* Optional canonical literal document tokens. The existing per-name
   * copy lanes then carry exact scalar bytes instead of job identities. */
  const uint8_t *literal_values;
  const shell_dep_printf_assignment_request_t *literal_writes;
  const shell_dep_printf_scalar_ref_t *literal_copies;
  const shell_dep_scalar_equality_witness_t *literal_equalities;
  const shell_flow_literal_scalar_catalog_t *literal_catalog;
  /* A separate symbolic fact over the same transfer: a selected value
   * was obtained by reading this protected name, not merely equal to it. */
  const char *protected_name;
  size_t protected_length;
  shell_dep_wait_scalar_t result_seed;
  uint16_t result_point;
  unsigned copy_count;
  const char *name;
  size_t length;
} flow_job_state_t;

static SHELL_NONNULL(1, 2, 3) bool flow_job_capture_matches(
    const shell_dep_graph_t *dep, const shell_flow_point_t *point,
    const char *name, size_t length) {
  uint8_t document = point->kind == SHELL_FLOW_ENTRY_SCALAR_STORE
                         ? point->entry_scalar_document
                         : point->job_capture_document;
  const shell_dep_doc_t *doc = &dep->nodes[document].doc;
  return shell_dep_doc_env_name_equals(doc, name, length);
}

static SHELL_NONNULL(1, 2, 3) bool flow_job_clobbers_scalar(
    const shell_dep_graph_t *dep, const shell_flow_point_t *point,
    const char *name, size_t length) {
  return ((point->kind == SHELL_FLOW_JOB_CAPTURE ||
           point->kind == SHELL_FLOW_ENTRY_SCALAR_STORE ||
           point->kind == SHELL_FLOW_DECIMAL_CAPTURE_SAVE) &&
          flow_job_capture_matches(dep, point, name, length)) ||
         (point->kind == SHELL_FLOW_INVOKE &&
          !shell_dep_job_analysis_preserves_scalar(
              &dep->nodes[point->owner].cmd, name, length));
}

static SHELL_NONNULL(1, 2, 3) bool flow_pristine_name_clobbered(
    const shell_dep_graph_t *dep, const shell_flow_point_t *point,
    const char *name, size_t length) {
  bool opaque = point->kind == SHELL_FLOW_SCOPE_ENTRY ||
                point->kind == SHELL_FLOW_SCOPE_RESTORE ||
                (point->kind == SHELL_FLOW_TEMP_OPTIND_SETUP && length == 6u &&
                 !memcmp(name, "OPTIND", 6u)) ||
                (point->kind == SHELL_FLOW_PIPELINE_STATUS &&
                 !flow_pipeline_preserves_parent_scalars(dep, point));
  if (point->kind == SHELL_FLOW_INVOKE)
    opaque = !shell_dep_job_analysis_preserves_scalar(
        &dep->nodes[point->owner].cmd, name, length);
  if (point->kind == SHELL_FLOW_INVOKE && opaque) {
    const shell_dep_cmd_t *cmd = &dep->nodes[point->owner].cmd;
    uint16_t operation = shell_dep_env_operation(cmd->status_env);
    shell_dep_wait_result_request_t request;
    if (operation == SHELL_DEP_ENV_EXPORT ||
        operation == SHELL_DEP_ENV_REMOVE_EXPORT ||
        operation == SHELL_DEP_ENV_UNSET || shell_dep_optind_unset_reset(cmd) ||
        shell_dep_wait_parent_result_request(cmd, &request))
      opaque =
          false; /* These certified writes install no converting attributes. */
    shell_dep_read_scalar_effect_t input =
        shell_dep_read_scalar_effect(cmd, name, length);
    if (input == SHELL_DEP_READ_SCALAR_REPLACE ||
        input == SHELL_DEP_READ_SCALAR_EMPTY)
      opaque =
          false; /* Ordinary read writes install no converting attributes. */
  }
  if (point->kind == SHELL_FLOW_FILE_SETUP)
    opaque = !shell_dep_literal_setup_preserves_scalars(
        &dep->nodes[point->owner].cmd);
  return opaque;
}

/* A successful assignment is not enough to prove that it stored a byte
 * string unchanged: an earlier current-shell operation may have installed
 * value-converting attributes or redirected the name. Under the pristine
 * launcher contract, only the qualified entry lane starts attribute-clean.
 * Reuse the ordinary barrier schedule; a store cannot re-establish that
 * invariant if it first had to pass through an unknown name mutation. */
static SHELL_NONNULL(1, 2, 3, 4, 6) void flow_capture_pristine_names(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_schedule_t *schedule, const char *name, size_t length,
    uint16_t *proof) {
  shell_flow_point_set_t barriers = {0};
  for (uint16_t at = 0; at < graph->point_count; ++at)
    if (flow_pristine_name_clobbered(dep, &graph->points[at], name, length))
      shell_flow_point_insert(&barriers, at);
  shell_flow_barrier_origin_index(graph, schedule, SHELL_FLOW_ENTRY_ID,
                                  &barriers, proof);
}

static SHELL_NONNULL(1, 2, 3) bool flow_capture_value_clobbered(
    const shell_dep_graph_t *dep, const shell_flow_point_t *point,
    const char *name, size_t length) {
  bool overwritten = false;
  switch (point->kind) {
  case SHELL_FLOW_CAPTURE_ATTEMPT:
  case SHELL_FLOW_CAPTURE_SUCCESS:
    overwritten = shell_dep_doc_env_name_equals(
        &dep->nodes[point->capture_document].doc, name, length);
    break;
  case SHELL_FLOW_SCOPE_ENTRY:
  case SHELL_FLOW_SCOPE_RESTORE:
    overwritten = true; /* Child scope does not retain parent values. */
    break;
  case SHELL_FLOW_TEMP_OPTIND_SETUP:
    overwritten = length == 6u && !memcmp(name, "OPTIND", 6u);
    break;
  case SHELL_FLOW_FILE_SETUP:
    overwritten = !shell_dep_literal_setup_preserves_scalars(
        &dep->nodes[point->owner].cmd);
    break;
  default:
    overwritten = flow_job_clobbers_scalar(dep, point, name, length);
    break;
  }
  return overwritten;
}

static SHELL_NONNULL(1, 2, 3, 5) void flow_capture_barriers(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const char *name, size_t length, shell_flow_point_set_t *barriers) {
  *barriers = (shell_flow_point_set_t){0};
  for (uint16_t at = 0; at < graph->point_count; ++at)
    if (flow_capture_value_clobbered(dep, &graph->points[at], name, length))
      shell_flow_point_insert(barriers, at);
}

void shell_flow_saved_capture_origins(const shell_dep_graph_t *dep,
                                      const shell_flow_graph_t *graph,
                                      const shell_flow_schedule_t *schedule,
                                      const char *name, size_t length,
                                      uint16_t *origins) {
  shell_flow_point_set_t barriers;
  uint16_t pristine[SHELL_FLOW_MAX_POINTS];
  flow_capture_pristine_names(dep, graph, schedule, name, length, pristine);
  flow_capture_barriers(dep, graph, name, length, &barriers);
  shell_flow_barrier_origin_index(graph, schedule, SHELL_FLOW_ENTRY_ID,
                                  &barriers, origins);
  /* A failed capture and any other write supersede a prior snapshot but
   * provide no usable new value. The shared barrier index represents
   * mixed paths, and also owns ties in the incoming route relation. */
  for (uint16_t at = 0; at < graph->point_count; ++at)
    if (origins[at] >= graph->point_count ||
        graph->points[origins[at]].kind != SHELL_FLOW_CAPTURE_SUCCESS ||
        pristine[origins[at]] != SHELL_FLOW_ENTRY_ID)
      origins[at] = SHELL_FLOW_NO_POINT;
}

void shell_flow_saved_scalar_store_cover(const shell_dep_graph_t *dep,
                                         const shell_flow_graph_t *graph,
                                         const shell_flow_schedule_t *schedule,
                                         const char *name, size_t length,
                                         uint32_t *origins, bool include_copy) {
  shell_flow_point_set_t barriers;
  uint16_t pristine[SHELL_FLOW_MAX_POINTS];
  flow_capture_pristine_names(dep, graph, schedule, name, length, pristine);
  flow_capture_barriers(dep, graph, name, length, &barriers);
  shell_flow_barrier_origin_cover_index(graph, schedule, SHELL_FLOW_ENTRY_ID,
                                        &barriers, origins);
  for (uint16_t at = 0; at < graph->point_count; ++at) {
    for (uint32_t pair = origins[at]; pair; pair >>= 16u) {
      unsigned point = (uint16_t)pair;
      if (!point || point > graph->point_count ||
          pristine[point - 1u] != SHELL_FLOW_ENTRY_ID) {
        origins[at] = 0u;
        break;
      }
      const shell_flow_point_t *store = &graph->points[point - 1u];
      if (store->kind == SHELL_FLOW_CAPTURE_SUCCESS)
        continue;
      if (!(include_copy && store->kind == SHELL_FLOW_JOB_CAPTURE &&
            dep->nodes[store->owner].cmd.status_job_handle_copy)) {
        origins[at] = 0u; /* An overwrite on any lane defeats the proof. */
        break;
      }
    }
  }
}

void shell_flow_saved_capture_cover(const shell_dep_graph_t *dep,
                                    const shell_flow_graph_t *graph,
                                    const shell_flow_schedule_t *schedule,
                                    const char *name, size_t length,
                                    uint32_t *origins) {
  shell_flow_saved_scalar_store_cover(dep, graph, schedule, name, length,
                                      origins, false);
}

bool shell_flow_scalar_copy_source(const shell_dep_graph_t *dep,
                                   const shell_flow_point_t *point,
                                   const char **name, size_t *length) {
  return point->kind == SHELL_FLOW_JOB_CAPTURE &&
         dep->nodes[point->owner].cmd.status_job_handle_copy &&
         shell_dep_job_copy_document(
             &dep->nodes[point->job_capture_document].doc, name, length);
}

static SHELL_NONNULL(1, 2) bool flow_literal_scalar_scope_barrier(
    const shell_dep_graph_t *dep, const shell_flow_point_t *point) {
  const shell_dep_node_t *node =
      point->owner < dep->node_count ? &dep->nodes[point->owner] : NULL;
  bool child = node && ((node->type == SHELL_NODE_CMD &&
                         (node->cmd.group_kinds & SHELL_GROUP_SUBSHELL)) ||
                        (node->type == SHELL_NODE_GROUP &&
                         node->group.kind == SHELL_GROUP_SUBSHELL));
  return child || point->kind == SHELL_FLOW_SCOPE_ENTRY ||
         point->kind == SHELL_FLOW_SCOPE_RESTORE ||
         (point->kind == SHELL_FLOW_PIPELINE_STATUS &&
          !flow_pipeline_preserves_parent_scalars(dep, point));
}

static SHELL_NONNULL(1, 2, 3, 4, 6) void flow_project_entry_scalar(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, uint16_t store,
    shell_flow_entry_scalar_index_t *out) {
  *out = (shell_flow_entry_scalar_index_t){
      .document = SHELL_FLOW_NO_OWNER, .value_document = SHELL_FLOW_NO_OWNER};
  if (store == SHELL_FLOW_NO_POINT)
    return;
  const shell_flow_point_t *first = &flow->points[store];
  const shell_dep_doc_t *doc = &dep->nodes[first->entry_scalar_document].doc;
  out->document = first->entry_scalar_document;
  uint8_t literal = flow->entry_scalar_alias_value[first->owner];
  out->value_document = literal ? literal - 1u : out->document;
  shell_flow_point_set_t barriers = {0};
  uint16_t origins[SHELL_FLOW_MAX_POINTS];
  shell_flow_point_insert(&barriers, store);
  for (uint16_t at = 0; at < flow->point_count; ++at) {
    const shell_flow_point_t *point = &flow->points[at];
    const shell_dep_node_t *node =
        point->owner < dep->node_count ? &dep->nodes[point->owner] : NULL;
    bool can_change_on_setup =
        point->kind == SHELL_FLOW_FILE_SETUP &&
        !(node && node->type == SHELL_NODE_CMD &&
          shell_dep_literal_setup_preserves_scalars(&node->cmd));
    if (flow_literal_scalar_scope_barrier(dep, point) ||
        flow_job_clobbers_scalar(dep, point, doc->name, doc->name_len) ||
        can_change_on_setup)
      shell_flow_point_insert(&barriers, at);
  }
  shell_flow_barrier_origin_index(flow, schedule, SHELL_FLOW_ENTRY_ID,
                                  &barriers, origins);
  shell_flow_owner_set_t changed = {0};
  for (uint16_t j = 0; j < commands->invocation_count; ++j) {
    uint16_t at = commands->invocation[j];
    uint8_t owner = flow->points[at].owner;
    const shell_dep_cmd_t *cmd = &dep->nodes[owner].cmd;
    bool exact = origins[at] == store && !cmd->status_pipeline &&
                 !(cmd->group_kinds & SHELL_GROUP_SUBSHELL);
    shell_flow_owner_insert(exact ? &out->live : &changed, owner);
  }
  for (size_t j = 0; j < sizeof out->live.bits; ++j)
    out->live.bits[j] &= (uint8_t)~changed.bits[j];
}

void shell_flow_entry_scalar_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule,
    shell_flow_entry_scalar_index_t *out) {
  const shell_flow_point_t *entry = &flow->points[SHELL_FLOW_ENTRY_ID];
  uint16_t store =
      entry->successor_count == 1u ? entry->successor[0] : SHELL_FLOW_NO_POINT;
  if (store != SHELL_FLOW_NO_POINT &&
      flow->points[store].kind != SHELL_FLOW_ENTRY_SCALAR_STORE)
    store = SHELL_FLOW_NO_POINT;
  flow_project_entry_scalar(dep, flow, commands, schedule, store, out);
}

void shell_flow_entry_scalar_named_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, const char *name, size_t length,
    shell_flow_entry_scalar_index_t *out) {
  uint16_t selected = SHELL_FLOW_NO_POINT;
  for (uint16_t at = SHELL_FLOW_ENTRY_ID;
       flow->points[at].successor_count == 1u;) {
    at = flow->points[at].successor[0];
    const shell_flow_point_t *point = &flow->points[at];
    if (point->kind != SHELL_FLOW_ENTRY_SCALAR_STORE)
      break;
    const shell_dep_doc_t *doc = &dep->nodes[point->entry_scalar_document].doc;
    if (shell_dep_doc_env_name_equals(doc, name, length))
      selected = at;
  }
  flow_project_entry_scalar(dep, flow, commands, schedule, selected, out);
}

typedef struct {
  uint8_t document;
  uint16_t length;
  char bytes[256];
} flow_literal_value_key_t;

static int flow_literal_value_compare(const void *left, const void *right) {
  const flow_literal_value_key_t *a = left, *b = right;
  if (a->length != b->length)
    return a->length < b->length ? -1 : 1;
  return memcmp(a->bytes, b->bytes, a->length);
}

static SHELL_NONNULL(1, 3, 5) bool flow_literal_captured_bytes(
    const shell_dep_graph_t *dep, uint8_t source, char *bytes, size_t capacity,
    size_t *length) {
  size_t used;
  if (!shell_dep_literal_stdout_bytes(dep, source, bytes, capacity, &used))
    return false;
  while (used && bytes[used - 1u] == '\n')
    --used;
  *length = used;
  return true;
}

static SHELL_NONNULL(1, 3, 4, 6) bool flow_literal_read_bytes(
    const shell_dep_graph_t *dep, uint8_t owner,
    shell_dep_printf_assignment_request_t *write, char *bytes, size_t capacity,
    size_t *length) {
  const char *empty_target;
  size_t empty_width;
  if (shell_dep_read_zero_count_target(dep, owner, &empty_target,
                                       &empty_width)) {
    *write = (shell_dep_printf_assignment_request_t){empty_target, empty_width};
    *length = 0u;
    return true;
  }
  if (shell_dep_read_implicit_reply_effect(&dep->nodes[owner].cmd) ==
      SHELL_DEP_READ_SCALAR_EMPTY) {
    *write = (shell_dep_printf_assignment_request_t){"REPLY", 5u};
    *length = 0u;
    return true; /* Successful actual zero count, not timeout polling. */
  }
  shell_dep_read_literal_value_t read;
  const shell_dep_cmd_t *cmd = &dep->nodes[owner].cmd;
  bool known = cmd->read_input_origin_local
                   ? shell_dep_read_local_inline_value(dep, owner, &read, bytes,
                                                       capacity, length)
                   : cmd->read_input_local_process_source &&
                         shell_dep_read_local_process_value(
                             dep, owner, &read, bytes, capacity, length);
  if (!known || !read.complete)
    return false;
  *write = (shell_dep_printf_assignment_request_t){read.name, read.name_length};
  return true;
}

/* A finite incomplete input frame is not a successful read. It can
 * nevertheless assign bytes on raw failure when the retained read-role
 * projection excludes every unassigned failure. Setup failure remains
 * outside this observation, including a failed process-input open. */
static SHELL_NONNULL(1, 3, 4, 6) bool flow_literal_read_assigned_failure_bytes(
    const shell_dep_graph_t *dep, uint8_t owner,
    shell_dep_printf_assignment_request_t *write, char *bytes, size_t capacity,
    size_t *length) {
  const shell_dep_cmd_t *cmd = &dep->nodes[owner].cmd;
  if (!(cmd->read_outcomes & SHELL_DEP_READ_ASSIGNED_FAILURE) ||
      (cmd->read_outcomes &
       (SHELL_DEP_READ_UNASSIGNED_FAILURE | SHELL_DEP_READ_UNPROVED)))
    return false;
  shell_dep_read_literal_value_t read;
  bool known = cmd->read_input_origin_local
                   ? shell_dep_read_local_inline_value(dep, owner, &read, bytes,
                                                       capacity, length)
                   : cmd->read_input_local_process_source &&
                         shell_dep_read_local_process_value(
                             dep, owner, &read, bytes, capacity, length);
  if (!known || read.complete)
    return false;
  *write = (shell_dep_printf_assignment_request_t){read.name, read.name_length};
  return true;
}

bool shell_flow_literal_scalar_source_bytes(const shell_dep_graph_t *dep,
                                            uint8_t source, char *bytes,
                                            size_t capacity, size_t *length) {
  if (source >= dep->node_count)
    return false;
  const shell_dep_node_t *node = &dep->nodes[source];
  if (node->type == SHELL_NODE_DOC)
    return shell_dep_doc_write_exact_scalar_value(&node->doc, bytes, capacity,
                                                  length);
  shell_dep_printf_assignment_request_t request;
  shell_dep_scalar_equality_witness_t equal;
  return node->type == SHELL_NODE_CMD &&
         (shell_dep_printf_literal_assignment_bytes(dep, source, &request,
                                                    bytes, capacity, length) ||
          flow_literal_read_bytes(dep, source, &request, bytes, capacity,
                                  length) ||
          flow_literal_read_assigned_failure_bytes(dep, source, &request, bytes,
                                                   capacity, length) ||
          flow_literal_captured_bytes(dep, source, bytes, capacity, length) ||
          shell_dep_scalar_equality_witness_bytes(&node->cmd, &equal, bytes,
                                                  capacity, length));
}

/* Canonical decoded literal documents, not store occurrence identities.
 * One bounded demand table is shared by every tracked scalar copy lane. */
static int flow_scalar_target_compare(const void *left, const void *right) {
  const shell_dep_printf_scalar_ref_t *a = left, *b = right;
  if (a->length != b->length)
    return a->length < b->length ? -1 : 1;
  return memcmp(a->name, b->name, a->length);
}

/* The source and destination name indexes use the same borrowed key
 * order. Intern each distinct name once, never a copy of its bytes. */
static SHELL_NONNULL(1) uint16_t
    flow_scalar_names_unique(shell_dep_printf_scalar_ref_t *names,
                             uint16_t count) {
  qsort(names, count, sizeof *names, flow_scalar_target_compare);
  unsigned unique = 0u;
  for (unsigned j = 0; j < count; ++j)
    if (!unique || flow_scalar_target_compare(&names[unique - 1u], &names[j]))
      names[unique++] = names[j];
  return (uint16_t)unique;
}

/* A counted ordinary two-scalar string comparison may transfer an
 * existing nonempty equality witness along its matching raw return.
 * Do not interpret conditional patterns, special $! roles or setup. */
static SHELL_NONNULL(1, 2) bool flow_passive_peer_equality(
    const shell_dep_cmd_t *cmd, shell_dep_scalar_comparison_t *out) {
  if ((cmd->kind != SHELL_COMMAND_SIMPLE &&
       cmd->kind != SHELL_COMMAND_CONDITIONAL) ||
      cmd->has_redirections || cmd->status_pipeline || cmd->backgrounded ||
      (cmd->group_kinds & SHELL_GROUP_SUBSHELL) ||
      !shell_dep_scalar_string_comparison(cmd, out) || !out->left ||
      !out->right)
    return false;
  /* The conditional recipe requires a quoted right-hand scalar and
   * therefore excludes pattern interpretation. Its inner negation is
   * separate from a surrounding list/pipeline negation. */
  if (cmd->kind == SHELL_COMMAND_CONDITIONAL)
    out->unequal ^= cmd->conditional_negated;
  return true;
}

/* Both scalar and environment analyses need the same temporary-prefix
 * census before admitting an ordinary builtin's parent write. */
static SHELL_NONNULL(1) shell_flow_owner_set_t
    flow_scalar_prefixed_owners(const shell_dep_graph_t *dep) {
  shell_flow_owner_set_t prefixed = {0};
  for (uint32_t j = 0; j < dep->edge_count; ++j) {
    const shell_dep_edge_t *edge = &dep->edges[j];
    if (edge->type == SHELL_EDGE_ENV &&
        edge->flags == SHELL_DEP_EDGE_FLAG_ENV_PREFIX &&
        edge->to < SHELL_DEP_MAX_NODES)
      shell_flow_owner_insert(&prefixed, edge->to);
  }
  return prefixed;
}

static SHELL_NONNULL(1, 2, 3, 4) bool flow_catalog_materialize_stores(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    shell_flow_literal_scalar_catalog_t *catalog, uint32_t *remaining);

static SHELL_NONNULL(1, 2) void flow_catalog_add_copy_source(
    shell_flow_literal_scalar_catalog_t *catalog, const char *name,
    size_t width) {
  if (catalog->copy_source_count == SHELL_DEP_MAX_NODES) {
    catalog->copy_source_overflow = true;
    return;
  }
  catalog->copy_source[catalog->copy_source_count++] =
      (shell_dep_printf_scalar_ref_t){name, width};
}

typedef struct {
  shell_word_reference_set_t refs;
  uint8_t token[SHELL_WORD_REFERENCE_SLOTS]; /* UINT8_MAX: assignment document
                                                RHS. */
} flow_catalog_contributor_set_t;

static SHELL_NONNULL(1) const
    flow_catalog_contributor_set_t *flow_catalog_contributors(
        const shell_flow_literal_scalar_catalog_t *catalog, uint8_t document) {
  return catalog->contributors && catalog->contributor_slot[document]
             ? &((const flow_catalog_contributor_set_t *)catalog
                     ->contributors)[catalog->contributor_slot[document] - 1u]
             : NULL;
}

static SHELL_NONNULL(1, 3) const
    char *flow_contributor_name(const shell_dep_graph_t *dep, uint8_t document,
                                const flow_catalog_contributor_set_t *set,
                                uint8_t j) {
  const char *base = set->token[j] == UINT8_MAX
                         ? dep->nodes[document].doc.value
                         : dep->nodes[document].cmd.tokens[set->token[j]];
  return base + set->refs.spans[j].offset;
}

static SHELL_NONNULL(1, 2, 4) void flow_catalog_add_contributor_set(
    const shell_dep_graph_t *dep, shell_flow_literal_scalar_catalog_t *catalog,
    uint8_t document, const flow_catalog_contributor_set_t *set) {
  if (!set->refs.count || catalog->contributor_slot[document] ||
      catalog->contributor_count == dep->node_count)
    return;
  if (!catalog->contributors)
    catalog->contributors = malloc(dep->node_count * sizeof *set);
  if (!catalog->contributors)
    return;
  ((flow_catalog_contributor_set_t *)
       catalog->contributors)[catalog->contributor_count] = *set;
  catalog->contributor_slot[document] = ++catalog->contributor_count;
  for (uint8_t j = 0; j < set->refs.count; ++j)
    flow_catalog_add_copy_source(catalog,
                                 flow_contributor_name(dep, document, set, j),
                                 set->refs.spans[j].length);
}

static SHELL_NONNULL(1, 2, 4) void flow_catalog_add_contributors(
    const shell_dep_graph_t *dep, shell_flow_literal_scalar_catalog_t *catalog,
    uint8_t document, const shell_word_reference_set_t *refs) {
  flow_catalog_contributor_set_t set = {.refs = *refs};
  memset(set.token, UINT8_MAX, sizeof set.token);
  flow_catalog_add_contributor_set(dep, catalog, document, &set);
}

static SHELL_NONNULL(1, 2) void flow_catalog_add_printf_contributors(
    const shell_dep_graph_t *dep, shell_flow_literal_scalar_catalog_t *catalog,
    uint8_t owner) {
  shell_dep_printf_scalar_ref_t refs[SHELL_DEP_PRINTF_MAX_SCALARS];
  size_t count = shell_dep_printf_plain_data_references(dep, owner, refs);
  if (!count || count > SHELL_WORD_REFERENCE_SLOTS)
    return;
  const shell_dep_cmd_t *cmd = &dep->nodes[owner].cmd;
  flow_catalog_contributor_set_t set = {0};
  for (size_t j = 0; j < count; ++j) {
    bool found = false;
    uintptr_t name = (uintptr_t)refs[j].name;
    for (uint32_t token = cmd->effective_command_token + 1u;
         token < cmd->token_count; ++token) {
      uintptr_t base = (uintptr_t)cmd->tokens[token];
      if (name < base || name - base > cmd->token_lens[token] ||
          name - base > UINT16_MAX || refs[j].length > UINT16_MAX ||
          refs[j].length > cmd->token_lens[token] - (name - base))
        continue;
      set.token[j] = (uint8_t)token;
      set.refs.spans[j] = (shell_word_reference_span_t){
          (uint16_t)(name - base), (uint16_t)refs[j].length};
      found = true;
      break;
    }
    if (!found)
      return;
  }
  set.refs.count = (uint8_t)count;
  flow_catalog_add_contributor_set(dep, catalog, owner, &set);
}

typedef struct {
  uint8_t token[SHELL_DEP_MAX_TOKENS], offset[SHELL_DEP_MAX_TOKENS], count;
  /* Only actually selected split data consumes this bounded query-owned
   * byte arena. Source tokens of ordinary vectors retain their coordinates. */
  uint64_t split_fields;
  uint16_t split_begin[SHELL_DEP_MAX_TOKENS],
      split_length[SHELL_DEP_MAX_TOKENS];
  uint16_t split_used;
  char split_bytes[SHELL_REACHED_VECTOR_CAPACITY];
  bool ready, valid;
} flow_getopts_data_plan_t;

typedef struct {
  const shell_dep_graph_t *dep;
  const shell_flow_graph_t *flow;
  const shell_flow_schedule_t *schedule;
  const shell_flow_positional_frame_t *frames;
  uint32_t *remaining;
  uint8_t owner;
  bool limited;
  shell_reached_positional_named_lookup_fn lookup;
  void *lookup_context;
  flow_getopts_data_plan_t plan;
} flow_getopts_actual_data_t;

typedef enum {
  FLOW_GETOPTS_SCALAR,
  FLOW_GETOPTS_VECTOR,
  FLOW_GETOPTS_JOIN,
  FLOW_GETOPTS_AFFIX,
  FLOW_GETOPTS_REPEAT,
  FLOW_GETOPTS_SPLIT
} flow_getopts_data_kind_t;
typedef struct {
  flow_getopts_data_kind_t kind;
  unsigned fields, repetitions;
  shell_flow_positional_frame_t span;
  shell_word_positional_affix_t affix;
} flow_getopts_data_word_t;

static bool flow_getopts_data_word(const shell_dep_cmd_t *cmd, unsigned token,
                                   unsigned count,
                                   flow_getopts_data_word_t *out) {
  const char *word = cmd->tokens[token];
  size_t width = cmd->token_lens[token];
  if (shell_word_bare_split_reference(word, width))
    return false; /* lexical count is not actual split count */
  *out = (flow_getopts_data_word_t){.kind = FLOW_GETOPTS_SCALAR,
                                    .fields = 1u,
                                    .span = {.owner = SHELL_FLOW_NO_OWNER,
                                             .count = (uint8_t)count,
                                             .maximum = UINT8_MAX}};
  shell_word_positional_slice_t slice;
  shell_positional_word_t positional =
      shell_expand_positional_word(word, width);
  if (shell_word_quoted_positional_slice(word, width, &slice)) {
    if (!shell_reached_positional_slice_frame(&out->span, slice))
      return false;
    out->kind = slice.joined ? FLOW_GETOPTS_JOIN : FLOW_GETOPTS_VECTOR;
    out->fields = slice.joined ? 1u : out->span.count;
  } else if (positional == SHELL_POSITIONAL_WORD_VECTOR) {
    if (count == UINT8_MAX)
      return false;
    out->kind = FLOW_GETOPTS_VECTOR;
    out->fields = count;
  } else if (positional == SHELL_POSITIONAL_WORD_JOINED) {
    out->kind = FLOW_GETOPTS_JOIN;
  } else if (shell_word_repeated_positional_vectors(word, width,
                                                    &out->repetitions)) {
    if (count == UINT8_MAX)
      return false;
    out->kind = FLOW_GETOPTS_REPEAT;
    out->fields = count ? 1u + out->repetitions * (count - 1u) : 0u;
  } else if (shell_word_positional_affixes(word, width, &out->affix)) {
    if (count == UINT8_MAX)
      return false;
    out->kind = FLOW_GETOPTS_AFFIX;
    out->fields = count ? count : 1u;
  }
  return true;
}

/* A projected explicit data list can contribute no arguments at all.
 * Bash then parses the actual current positionals, not an empty substitute.
 * First compute the explicit field count independently of that fallback. */
static unsigned
flow_getopts_explicit_count(const shell_dep_cmd_t *cmd,
                            shell_flow_positional_frame_t frame) {
  unsigned first, fixed, vectors;
  if (!shell_dep_getopts_explicit_vector_data(cmd, &first, &fixed, &vectors))
    return UINT8_MAX;
  unsigned count = 0u;
  for (unsigned token = first; token < cmd->token_count; ++token) {
    flow_getopts_data_word_t word;
    if (!flow_getopts_data_word(cmd, token, frame.count, &word) ||
        word.fields > SHELL_DEP_MAX_TOKENS - count)
      return UINT8_MAX;
    count += word.fields;
  }
  return count;
}

static unsigned flow_getopts_actual_count(const shell_dep_cmd_t *cmd,
                                          shell_flow_positional_frame_t frame) {
  if (shell_dep_getopts_form(cmd) == SHELL_DEP_GETOPTS_POSITIONAL)
    return frame.count;
  unsigned count = flow_getopts_explicit_count(cmd, frame);
  return count ? count : frame.count;
}

static bool flow_getopts_position_read(flow_getopts_actual_data_t *actual,
                                       unsigned index, char *bytes,
                                       size_t capacity, size_t *written) {
  bool known;
  if (!shell_reached_positional_field_with_bindings_limited(
          actual->dep, actual->flow, actual->schedule, actual->frames,
          actual->owner, index, bytes, capacity, written, &known,
          actual->remaining, actual->lookup, actual->lookup_context)) {
    actual->limited = true;
    return false;
  }
  return known;
}

static bool flow_getopts_plan_split(flow_getopts_actual_data_t *actual,
                                    unsigned token,
                                    const shell_dep_word_value_t *value) {
  flow_getopts_data_plan_t *plan = &actual->plan;
  if (!value || value->count > (size_t)SHELL_DEP_MAX_TOKENS - plan->count)
    return false;
  shell_netstring_iter_t iter;
  shell_netstring_view_t field;
  if (shell_netstring_iter_init(&iter, value->netargv, value->length) !=
      SHELL_NETSTRING_OK)
    return false;
  unsigned seen = 0u;
  while (shell_netstring_iter_next(&iter, &field) == SHELL_NETSTRING_OK) {
    if (field.payload_length > sizeof plan->split_bytes - plan->split_used)
      return false;
    unsigned at = plan->count++;
    plan->token[at] = (uint8_t)token;
    plan->offset[at] = (uint8_t)seen++;
    plan->split_fields |= UINT64_C(1) << at;
    plan->split_begin[at] = plan->split_used;
    plan->split_length[at] = (uint16_t)field.payload_length;
    memcpy(plan->split_bytes + plan->split_used, field.payload,
           field.payload_length);
    plan->split_used += (uint16_t)field.payload_length;
  }
  return seen == value->count;
}

/* One bounded logical-coordinate map per actually queried parser batch.
 * Traversed-prefix checks and later OPTARG reads reuse the same plan.
 * Neither per-source graph storage nor a value table is allocated. */
static bool flow_getopts_actual_plan(flow_getopts_actual_data_t *actual) {
  flow_getopts_data_plan_t *plan = &actual->plan;
  if (plan->ready)
    return plan->valid;
  plan->ready = true;
  const shell_dep_cmd_t *cmd = &actual->dep->nodes[actual->owner].cmd;
  unsigned count = actual->frames[actual->owner].count;
  if (shell_dep_getopts_form(cmd) == SHELL_DEP_GETOPTS_EXPLICIT) {
    unsigned first, fixed, vectors;
    if (!shell_dep_getopts_explicit_vector_data(cmd, &first, &fixed, &vectors))
      return false;
    for (unsigned token = first; token < cmd->token_count; ++token) {
      uint64_t cost = (uint64_t)cmd->token_lens[token] + 1u;
      if (cost > *actual->remaining) {
        actual->limited = true;
        return false;
      }
      *actual->remaining -= (uint32_t)cost;
      if (shell_word_special_reference(cmd->tokens[token],
                                       cmd->token_lens[token], "@*", false)) {
        if (!actual->lookup)
          return false;
        shell_reached_vector_cache_t cache = {0};
        const shell_dep_word_value_t *value =
            shell_reached_split_frame_materialize(
                actual->dep, actual->flow, actual->schedule, actual->frames,
                actual->owner, actual->frames[actual->owner], &cache,
                actual->remaining, &actual->limited, actual->lookup,
                actual->lookup_context);
        bool admitted = flow_getopts_plan_split(actual, token, value);
        shell_reached_vector_destroy(&cache);
        if (!admitted)
          return false;
        continue;
      }
      unsigned position;
      bool indexed = shell_word_bare_positional_reference(
          cmd->tokens[token], cmd->token_lens[token], &position);
      if (indexed) {
        if (!actual->lookup)
          return false;
        selected_replacement_composition_t input = {
            .dep = actual->dep,
            .flow = actual->flow,
            .schedule = actual->schedule,
            .frames = actual->frames,
            .frame = actual->frames[actual->owner],
            .owner = actual->owner,
            .remaining = actual->remaining,
            .lookup = actual->lookup,
            .lookup_context = actual->lookup_context};
        const char *bytes = NULL;
        size_t length = 0u;
        shell_word_scalar_binding_t binding =
            selected_replacement_position(position, &bytes, &length, &input);
        shell_reached_vector_cache_t cache = {0};
        const shell_dep_word_value_t *value =
            shell_reached_split_bound_scalar_materialize(
                actual->owner, binding, bytes, length,
                actual->dep->entry_character_mode, actual->lookup,
                actual->lookup_context, &cache, actual->remaining,
                &input.limited);
        bool admitted = flow_getopts_plan_split(actual, token, value);
        shell_reached_vector_destroy(&cache);
        actual->limited |= input.limited;
        if (!admitted)
          return false;
        continue;
      }
      const char *name;
      size_t width;
      if (shell_word_bare_named_parameter(
              cmd->tokens[token], cmd->token_lens[token], &name, &width) &&
          shell_builtin_plain_scalar_name(name, width)) {
        if (!actual->lookup)
          return false;
        shell_reached_vector_cache_t cache = {0};
        const shell_dep_word_value_t *value =
            shell_reached_split_named_materialize(
                actual->owner, name, width, actual->dep->entry_character_mode,
                actual->lookup, actual->lookup_context, &cache,
                actual->remaining, &actual->limited);
        bool admitted = flow_getopts_plan_split(actual, token, value);
        shell_reached_vector_destroy(&cache);
        if (!admitted)
          return false;
        continue;
      }
      flow_getopts_data_word_t word;
      if (!flow_getopts_data_word(cmd, token, count, &word) ||
          word.fields > (unsigned)SHELL_DEP_MAX_TOKENS - plan->count)
        return false;
      for (unsigned j = 0; j < word.fields; ++j) {
        plan->token[plan->count] = (uint8_t)token;
        plan->offset[plan->count++] = (uint8_t)j;
      }
    }
  }
  if (!plan->count) {
    /* Either an implicit parser or an entirely empty explicit vector. */
    if (count == UINT8_MAX)
      return false;
    for (unsigned j = 0; j < count; ++j) {
      plan->token[j] = SHELL_FLOW_NO_OWNER;
      plan->offset[j] = (uint8_t)j;
    }
    plan->count = (uint8_t)count;
  }
  plan->valid = true;
  return true;
}

static bool flow_getopts_selected_word(flow_getopts_actual_data_t *actual,
                                       unsigned selected, unsigned *token,
                                       unsigned *index,
                                       flow_getopts_data_word_t *word) {
  if (!flow_getopts_actual_plan(actual) || selected >= actual->plan.count)
    return false;
  *token = actual->plan.token[selected];
  *index = actual->plan.offset[selected];
  if (actual->plan.split_fields & (UINT64_C(1) << selected)) {
    *word = (flow_getopts_data_word_t){.kind = FLOW_GETOPTS_SPLIT};
    return true;
  }
  if (*token == SHELL_FLOW_NO_OWNER)
    return true;
  const shell_dep_cmd_t *cmd = &actual->dep->nodes[actual->owner].cmd;
  uint64_t cost = (uint64_t)cmd->token_lens[*token] + 1u;
  if (cost > *actual->remaining) {
    actual->limited = true;
    return false;
  }
  *actual->remaining -= (uint32_t)cost;
  return flow_getopts_data_word(cmd, *token,
                                actual->frames[actual->owner].count, word);
}

/* Exact original-frame coordinate, independent of its bytes. */
static bool flow_getopts_forwarded_position(flow_getopts_actual_data_t *actual,
                                            unsigned selected,
                                            unsigned *index) {
  unsigned token, at;
  flow_getopts_data_word_t word;
  if (!flow_getopts_selected_word(actual, selected, &token, &at, &word))
    return false;
  shell_flow_positional_frame_t frame = actual->frames[actual->owner];
  if (token == SHELL_FLOW_NO_OWNER) {
    *index = at + 1u;
    return true;
  }
  const shell_dep_cmd_t *cmd = &actual->dep->nodes[actual->owner].cmd;
  switch (word.kind) {
  case FLOW_GETOPTS_SPLIT:
    return false; /* no identity for a split field merely by source spelling */
  case FLOW_GETOPTS_VECTOR:
    *index = word.span.skipped + at + 1u;
    return true;
  case FLOW_GETOPTS_JOIN:
    if (word.span.count != 1u)
      return false;
    *index = word.span.skipped + 1u;
    return true;
  case FLOW_GETOPTS_AFFIX:
    if (!frame.count || (!at && word.affix.prefix_length) ||
        (at + 1u == word.fields && word.affix.suffix_length))
      return false;
    *index = at + 1u;
    return true;
  case FLOW_GETOPTS_REPEAT: {
    unsigned second, copies;
    return shell_reached_positional_repeated_field(
               frame.count, word.repetitions, at, index, &second, &copies) &&
           copies == 1u;
  }
  case FLOW_GETOPTS_SCALAR:
    return shell_word_quoted_positional_reference(
               cmd->tokens[token], cmd->token_lens[token], index) &&
           frame.count != UINT8_MAX && *index <= frame.count;
  }
  return false;
}

static bool flow_getopts_actual_data_read(unsigned selected, char *bytes,
                                          size_t capacity, size_t *written,
                                          void *context) {
  flow_getopts_actual_data_t *actual = context;
  const shell_dep_cmd_t *cmd = &actual->dep->nodes[actual->owner].cmd;
  shell_flow_positional_frame_t frame = actual->frames[actual->owner];
  unsigned token, index;
  flow_getopts_data_word_t word;
  if (!flow_getopts_selected_word(actual, selected, &token, &index, &word))
    return false;
  if (token == SHELL_FLOW_NO_OWNER)
    return flow_getopts_position_read(actual, index + 1u, bytes, capacity,
                                      written);
  switch (word.kind) {
  case FLOW_GETOPTS_SPLIT:
    *written = actual->plan.split_length[selected];
    if (*written > capacity)
      return false;
    memcpy(bytes, actual->plan.split_bytes + actual->plan.split_begin[selected],
           *written);
    return true;
  case FLOW_GETOPTS_VECTOR:
    return flow_getopts_position_read(actual, word.span.skipped + index + 1u,
                                      bytes, capacity, written);
  case FLOW_GETOPTS_JOIN:
    return flow_selected_replacement_join(
        actual->dep, actual->flow, actual->schedule, actual->frames,
        actual->owner, word.span, bytes, capacity, written, actual->remaining,
        0u, false, actual->lookup, actual->lookup_context, &actual->limited);
  case FLOW_GETOPTS_AFFIX: {
    size_t prefix = !index ? word.affix.prefix_length : 0u;
    size_t suffix = index + 1u == word.fields ? word.affix.suffix_length : 0u;
    size_t width = 0u;
    if (prefix + suffix > capacity ||
        (frame.count &&
         !flow_getopts_position_read(actual, index + 1u, bytes + prefix,
                                     capacity - prefix - suffix, &width)))
      return false;
    memcpy(bytes, word.affix.prefix, prefix);
    memcpy(bytes + prefix + width, word.affix.suffix, suffix);
    *written = prefix + width + suffix;
    return true;
  }
  case FLOW_GETOPTS_REPEAT: {
    unsigned first, second, copies;
    if (!shell_reached_positional_repeated_field(
            frame.count, word.repetitions, index, &first, &second, &copies))
      return false;
    size_t used = 0u;
    for (unsigned j = 0; j < copies; ++j) {
      size_t width;
      if (!flow_getopts_position_read(actual, j ? second : first, bytes + used,
                                      capacity - used, &width))
        return false;
      used += width;
    }
    *written = used;
    return true;
  }
  case FLOW_GETOPTS_SCALAR: {
    if (shell_word_write_static_argument(cmd->tokens[token],
                                         cmd->token_lens[token], bytes,
                                         capacity, written))
      return true;
    selected_replacement_composition_t input = {.dep = actual->dep,
                                                .flow = actual->flow,
                                                .schedule = actual->schedule,
                                                .frames = actual->frames,
                                                .frame = frame,
                                                .owner = actual->owner,
                                                .remaining = actual->remaining,
                                                .lookup = actual->lookup,
                                                .lookup_context =
                                                    actual->lookup_context};
    bool exact = shell_word_write_completed_positional_value(
        cmd->tokens[token], cmd->token_lens[token], selected_replacement_named,
        selected_replacement_position, &input,
        actual->dep->entry_character_mode, bytes, capacity, written);
    if (input.limited)
      actual->limited = true;
    return exact;
  }
  }
  return false;
}

static bool flow_getopts_actual_optstring_read(unsigned token, char *bytes,
                                               size_t capacity, size_t *written,
                                               void *context) {
  flow_getopts_actual_data_t *actual = context;
  const shell_dep_cmd_t *cmd = &actual->dep->nodes[actual->owner].cmd;
  if (token >= cmd->token_count)
    return false;
  uint64_t cost = (uint64_t)cmd->token_lens[token] + 1u;
  if (cost > *actual->remaining) {
    actual->limited = true;
    return false;
  }
  *actual->remaining -= (uint32_t)cost;
  selected_replacement_composition_t input = {
      .dep = actual->dep,
      .flow = actual->flow,
      .schedule = actual->schedule,
      .frames = actual->frames,
      .frame = actual->frames[actual->owner],
      .owner = actual->owner,
      .remaining = actual->remaining,
      .lookup = actual->lookup,
      .lookup_context = actual->lookup_context};
  bool exact = shell_word_write_completed_positional_value(
      cmd->tokens[token], cmd->token_lens[token], selected_replacement_named,
      selected_replacement_position, &input, actual->dep->entry_character_mode,
      bytes, capacity, written);
  if (input.limited)
    actual->limited = true;
  return exact;
}

static bool
flow_getopts_actual_batch_field(const shell_dep_getopts_literal_batch_t *view,
                                bool mixed, flow_getopts_actual_data_t *actual,
                                unsigned index, char *bytes, size_t capacity,
                                size_t *written) {
  if (mixed)
    return flow_getopts_actual_data_read(index, bytes, capacity, written,
                                         actual);
  unsigned token = view->first + index;
  uint64_t cost = (uint64_t)view->data->token_lens[token] + 1u;
  if (cost > *actual->remaining) {
    actual->limited = true;
    return false;
  }
  *actual->remaining -= (uint32_t)cost;
  return shell_word_write_static_argument(view->data->tokens[token],
                                          view->data->token_lens[token], bytes,
                                          capacity, written);
}

static bool flow_getopts_actual_cursor_compatible(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_positional_frame_t *frames,
    const shell_dep_getopts_literal_batch_t *batches,
    const shell_flow_owner_set_t *mixed, uint8_t previous, uint8_t next,
    shell_dep_getopts_cursor_t cursor, uint32_t *remaining, bool *limited) {
  bool left = shell_flow_owner_contains(mixed, previous),
       right = shell_flow_owner_contains(mixed, next);
  if (!left && !right)
    return shell_dep_getopts_literal_cursor_compatible(
        &batches[previous], &batches[next], cursor, remaining, limited);
  if ((!left && !batches[previous].data) || (!right && !batches[next].data) ||
      !cursor.offset)
    return false;
  unsigned compared = cursor.argument + (cursor.offset > 1u);
  unsigned left_count = left ? flow_getopts_actual_count(
                                   &dep->nodes[previous].cmd, frames[previous])
                             : batches[previous].count;
  unsigned right_count =
      right ? flow_getopts_actual_count(&dep->nodes[next].cmd, frames[next])
            : batches[next].count;
  if (compared > left_count || compared > right_count)
    return false;
  /* A unique unchanged actual vector on every represented route proves
   * a traversed opaque payload's identity too; no byte equality is guessed. */
  if (shell_dep_getopts_form(&dep->nodes[previous].cmd) ==
          SHELL_DEP_GETOPTS_POSITIONAL &&
      shell_dep_getopts_form(&dep->nodes[next].cmd) ==
          SHELL_DEP_GETOPTS_POSITIONAL &&
      frames[previous].identity &&
      frames[previous].identity == frames[next].identity &&
      frames[previous].identity_skipped == frames[next].identity_skipped)
    return true;
  flow_getopts_actual_data_t l = {dep,       flow,         schedule, frames,
                                  remaining, previous,     false,    NULL,
                                  NULL,      {.count = 0u}},
                             r = {dep,  flow,  schedule, frames, remaining,
                                  next, false, NULL,     NULL,   {.count = 0u}};
  for (unsigned j = 0; j < compared; ++j) {
    if (left && right && frames[previous].identity &&
        frames[previous].identity == frames[next].identity) {
      unsigned li, ri;
      if (flow_getopts_forwarded_position(&l, j, &li) &&
          flow_getopts_forwarded_position(&r, j, &ri) &&
          li + frames[previous].identity_skipped ==
              ri + frames[next].identity_skipped)
        continue;
      if (l.limited || r.limited) {
        *limited = true;
        return false;
      }
    }
    char a[8192], b[8192];
    size_t an, bn;
    if (!flow_getopts_actual_batch_field(&batches[previous], left, &l, j, a,
                                         sizeof a, &an) ||
        !flow_getopts_actual_batch_field(&batches[next], right, &r, j, b,
                                         sizeof b, &bn) ||
        an != bn || memcmp(a, b, an)) {
      *limited = l.limited || r.limited;
      return false;
    }
  }
  return true;
}

typedef struct {
  uint8_t owner, pending_return;
  shell_dep_getopts_cursor_t cursor;
} flow_getopts_progress_t;

static bool flow_getopts_cursor_same(shell_dep_getopts_cursor_t a,
                                     shell_dep_getopts_cursor_t b) {
  return a.argument == b.argument && a.offset == b.offset;
}

/* A single bounded traversal retains a literal batch's next actual parser
 * cursor only on the selected independent raw-return lane. The fresh-batch
 * effect's existing census seeds the cursor; it does not become true of
 * subsequent scans. A local OPTIND prefix qualifies its own step, never a
 * parent continuation. */
static SHELL_NONNULL(1, 2, 3, 4, 5, 6, 7, 8) bool flow_getopts_progress_limited(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_positional_frame_t positional[SHELL_DEP_MAX_NODES],
    const shell_flow_owner_set_t *fresh, const shell_flow_owner_set_t *prefixed,
    shell_dep_getopts_cursor_t inputs[SHELL_DEP_MAX_NODES],
    uint32_t *remaining) {
  memset(inputs, 0, SHELL_DEP_MAX_NODES * sizeof(*inputs));
  if (!schedule->acyclic)
    return true;
  uint32_t charge = 5u * flow->point_count + dep->node_count;
  if (charge > *remaining)
    return false;
  *remaining -= charge;
  shell_dep_getopts_literal_batch_t batches[SHELL_DEP_MAX_NODES] = {0};
  shell_flow_owner_set_t mixed = {0};
  uint8_t forms[SHELL_DEP_MAX_NODES] = {0};
  bool limited = false;
  for (uint8_t owner = 0; owner < dep->node_count; ++owner) {
    if (dep->nodes[owner].type != SHELL_NODE_CMD)
      continue;
    const shell_dep_cmd_t *cmd = &dep->nodes[owner].cmd;
    shell_dep_getopts_form_t form = shell_dep_getopts_form(cmd);
    forms[owner] = (uint8_t)form;
    if (form != SHELL_DEP_GETOPTS_EXPLICIT &&
        form != SHELL_DEP_GETOPTS_POSITIONAL)
      continue;
    if (shell_flow_owner_contains(prefixed, owner))
      continue;
    const shell_dep_cmd_t *setter =
        form == SHELL_DEP_GETOPTS_POSITIONAL &&
                positional[owner].owner != SHELL_FLOW_NO_OWNER
            ? &dep->nodes[positional[owner].owner].cmd
            : NULL;
    if (form == SHELL_DEP_GETOPTS_POSITIONAL && !setter) {
      if (positional[owner].count != UINT8_MAX)
        shell_flow_owner_insert(&mixed, owner);
      continue;
    }
    (void)shell_dep_getopts_literal_batch(cmd, setter,
                                          positional[owner].skipped,
                                          &batches[owner], remaining, &limited);
    if (limited)
      return false;
    if (!batches[owner].data &&
        flow_getopts_actual_count(cmd, positional[owner]) != UINT8_MAX)
      shell_flow_owner_insert(&mixed, owner);
  }
  const flow_getopts_progress_t unknown = {SHELL_FLOW_NO_OWNER, 0u, {0u, 0u}};
  const shell_dep_getopts_cursor_t initial = {0u, 1u};
  shell_flow_point_set_t reached = {0};
  shell_flow_owner_set_t seen = {0};
  flow_getopts_progress_t incoming[SHELL_FLOW_MAX_POINTS];
  incoming[SHELL_FLOW_ENTRY_ID] = unknown;
  shell_flow_point_insert(&reached, SHELL_FLOW_ENTRY_ID);
  for (uint16_t j = 0; j < schedule->order.count; ++j) {
    uint16_t at = schedule->order.points[j];
    if (!shell_flow_point_contains(&reached, at))
      continue;
    const shell_flow_point_t *point = &flow->points[at];
    uint8_t owner = point->owner;
    const shell_dep_cmd_t *cmd =
        owner < dep->node_count && dep->nodes[owner].type == SHELL_NODE_CMD
            ? &dep->nodes[owner].cmd
            : NULL;
    flow_getopts_progress_t state = incoming[at];
    shell_dep_getopts_form_t form = cmd ? (shell_dep_getopts_form_t)forms[owner]
                                        : SHELL_DEP_GETOPTS_NOT_PARENT;
    bool parser = form == SHELL_DEP_GETOPTS_EXPLICIT ||
                  form == SHELL_DEP_GETOPTS_POSITIONAL;
    switch (point->kind) {
    case SHELL_FLOW_INVOKE:
      if (parser) {
        shell_dep_getopts_cursor_t cursor = {0u, 0u};
        bool mixed_batch = shell_flow_owner_contains(&mixed, owner);
        if (batches[owner].data || mixed_batch) {
          if (shell_flow_owner_contains(fresh, owner))
            cursor = initial;
          else if (state.owner != SHELL_FLOW_NO_OWNER &&
                   flow_getopts_actual_cursor_compatible(
                       dep, flow, schedule, positional, batches, &mixed,
                       state.owner, owner, state.cursor, remaining, &limited))
            cursor = state.cursor;
        }
        if (shell_flow_owner_contains(&seen, owner)) {
          if (!flow_getopts_cursor_same(inputs[owner], cursor))
            inputs[owner] = unknown.cursor;
        } else {
          shell_flow_owner_insert(&seen, owner);
          inputs[owner] = cursor;
        }
        state = unknown;
        if (cursor.offset) {
          if (mixed_batch) {
            flow_getopts_actual_data_t actual = {
                dep,   flow,  schedule, positional, remaining,
                owner, false, NULL,     NULL,       {.count = 0u}};
            shell_dep_getopts_fresh_result_t result;
            if (shell_dep_getopts_reached_result_at(
                    cmd, flow_getopts_actual_count(cmd, positional[owner]),
                    flow_getopts_actual_data_read,
                    flow_getopts_actual_optstring_read, &actual, cursor,
                    &result))
              state = (flow_getopts_progress_t){owner, result.raw_return,
                                                result.next};
            if (actual.limited)
              return false;
            break;
          }
          const shell_dep_getopts_literal_batch_t *view = &batches[owner];
          for (unsigned t = view->first; t < view->data->token_count; ++t) {
            uint64_t cost = (uint64_t)view->data->token_lens[t] + 1u;
            if (cost > *remaining)
              return false;
            *remaining -= (uint32_t)cost;
          }
          shell_dep_getopts_fresh_result_t result;
          const shell_dep_cmd_t *setter =
              form == SHELL_DEP_GETOPTS_POSITIONAL ? view->data : NULL;
          if (shell_dep_getopts_literal_result_at(
                  cmd, setter, positional[owner].skipped, cursor, &result))
            state = (flow_getopts_progress_t){owner, result.raw_return,
                                              result.next};
        }
      } else if (form != SHELL_DEP_GETOPTS_REJECTED_BEFORE_SCAN &&
                 (!cmd || form != SHELL_DEP_GETOPTS_NOT_PARENT ||
                  !shell_dep_job_analysis_preserves_scalar(cmd, "OPTIND", 6u)))
        state = unknown;
      break;
    case SHELL_FLOW_RETURN_FAILURE:
    case SHELL_FLOW_RETURN_SUCCESS:
      if (parser) {
        uint8_t expected = point->kind == SHELL_FLOW_RETURN_FAILURE
                               ? SHELL_DEP_RETURN_FAILURE
                               : SHELL_DEP_RETURN_SUCCESS;
        if (state.owner != owner || state.pending_return != expected)
          state = unknown;
        else
          state.pending_return = 0u;
      } else if (point->kind == SHELL_FLOW_RETURN_SUCCESS && cmd &&
                 shell_dep_optind_unset_reset(cmd))
        state = unknown;
      break;
    case SHELL_FLOW_OPTIND_RESET:
    case SHELL_FLOW_TEMP_OPTIND_SETUP:
    case SHELL_FLOW_PIPELINE_STATUS:
    case SHELL_FLOW_SCOPE_ENTRY:
    case SHELL_FLOW_SCOPE_RESTORE:
    case SHELL_FLOW_STATUS_CASE:
      state = unknown;
      break;
    case SHELL_FLOW_PREDICATE:
      if (!cmd || !shell_dep_flow_passive_scalar_predicate(cmd))
        state = unknown;
      break;
    case SHELL_FLOW_FILE_SETUP:
      if (!cmd || !shell_dep_literal_setup_preserves_scalars(cmd))
        state = unknown;
      break;
    default:
      break;
    }
    if (limited)
      return false;
    for (uint8_t e = 0; e < point->successor_count; ++e) {
      uint16_t to = point->successor[e];
      if (!shell_flow_point_contains(&reached, to)) {
        incoming[to] = state;
        shell_flow_point_insert(&reached, to);
      } else if (!flow_getopts_cursor_same(incoming[to].cursor, state.cursor) ||
                 incoming[to].pending_return != state.pending_return ||
                 (state.pending_return && incoming[to].owner != state.owner))
        incoming[to] = unknown;
      else if (incoming[to].owner != state.owner &&
               (incoming[to].owner == SHELL_FLOW_NO_OWNER ||
                state.owner == SHELL_FLOW_NO_OWNER ||
                !flow_getopts_actual_cursor_compatible(
                    dep, flow, schedule, positional, batches, &mixed,
                    incoming[to].owner, state.owner, state.cursor, remaining,
                    &limited)))
        incoming[to] = unknown;
      if (limited)
        return false;
    }
  }
  return true;
}

static SHELL_NONNULL(1) size_t
    flow_getopts_cursor_decimal(char decimal[3],
                                shell_dep_getopts_cursor_t next) {
  unsigned index = (unsigned)next.argument + 1u;
  size_t digits = 0u;
  if (index >= 10u)
    decimal[digits++] = (char)('0' + index / 10u);
  decimal[digits++] = (char)('0' + index % 10u);
  return digits;
}

static SHELL_NONNULL(1) uint8_t
    flow_getopts_optarg_token(const shell_dep_getopts_fresh_result_t *result) {
  if (!result->optarg_present)
    return FLOW_SCALAR_UNSET_TOKEN;
  if (!result->optarg_length_known)
    return FLOW_SCALAR_SET_OPAQUE_TOKEN;
  if (!result->optarg_length)
    return FLOW_SCALAR_SET_EMPTY_TOKEN;
  return result->optarg_length <= FLOW_SCALAR_BYTE_COUNT_MAX
             ? (uint8_t)(FLOW_SCALAR_BYTE_COUNT_BASE + result->optarg_length)
             : FLOW_SCALAR_SET_NONEMPTY_TOKEN;
}

static SHELL_NONNULL(1, 2) void flow_catalog_add_target_name(
    shell_flow_literal_scalar_catalog_t *catalog, const char *name,
    size_t width) {
  if (catalog->target_count ==
      sizeof catalog->target / sizeof catalog->target[0]) {
    catalog->target_overflow = true;
    return;
  }
  catalog->target[catalog->target_count++] =
      (shell_dep_printf_scalar_ref_t){name, width};
}

typedef struct {
  uint8_t target_token, value;
} flow_read_target_fact_t;

/* Pending read fields and OPTARG share the same actual byte-class
 * allocation before canonical sorting. Neither invents a graph owner. */
static SHELL_NONNULL(1, 2, 4, 5, 6, 7) uint8_t
    flow_catalog_pending_auxiliary(shell_flow_literal_scalar_catalog_t *catalog,
                                   const char *bytes, size_t length,
                                   uint32_t *remaining,
                                   flow_literal_value_key_t **keys,
                                   unsigned *used, unsigned *key_capacity,
                                   unsigned base_count, unsigned actual_nodes) {
  uint8_t value = !length ? FLOW_SCALAR_SET_EMPTY_TOKEN
                  : length <= FLOW_SCALAR_BYTE_COUNT_MAX
                      ? (uint8_t)(FLOW_SCALAR_BYTE_COUNT_BASE + length)
                      : FLOW_SCALAR_SET_NONEMPTY_TOKEN;
  /* Reuse an already retained identical byte class before spending one
   * of the bounded extra catalog IDs. Repeated target fields must not
   * exhaust the budget for later distinct values. Debit the comparison
   * walk, which is bounded by the existing scalar token universe. */
  if (value > SHELL_DEP_MAX_NODES && length) {
    if (*used > *remaining)
      return SHELL_FLOW_NO_OWNER;
    *remaining -= *used;
    for (unsigned j = 0; j < *used; ++j) {
      const flow_literal_value_key_t *entry = &(*keys)[j];
      if (entry->length == length && !memcmp(entry->bytes, bytes, length)) {
        value = entry->document + 1u;
        break;
      }
    }
  }
  if (value > SHELL_DEP_MAX_NODES && length &&
      actual_nodes + catalog->read_value_count < SHELL_DEP_MAX_NODES) {
    unsigned key = actual_nodes + catalog->read_value_count;
    unsigned needed_keys = base_count + catalog->read_value_count + 1u;
    if (needed_keys > *key_capacity) {
      unsigned expanded = *key_capacity * 2u;
      if (expanded < needed_keys)
        expanded = needed_keys;
      unsigned limit = base_count + SHELL_DEP_MAX_NODES - actual_nodes;
      if (expanded > limit)
        expanded = limit;
      flow_literal_value_key_t *more = realloc(*keys, expanded * sizeof *more);
      if (more) {
        *keys = more;
        *key_capacity = expanded;
      }
    }
    if (needed_keys <= *key_capacity) {
      flow_literal_value_key_t *entry = &(*keys)[(*used)++];
      entry->document = (uint8_t)key;
      entry->length = length;
      memcpy(entry->bytes, bytes, length);
      catalog->read_value_count++;
      value = (uint8_t)(key + 1u);
    }
  }
  return value;
}

static SHELL_NONNULL(1, 3, 4, 5) bool flow_catalog_read_facts(
    shell_flow_literal_scalar_catalog_t *catalog, uint8_t owner,
    const shell_dep_read_literal_fields_t *fields, unsigned *capacity,
    uint32_t *remaining, flow_literal_value_key_t **keys, unsigned *used,
    unsigned *key_capacity, unsigned base_count, unsigned actual_nodes) {
  if (fields->count > *remaining)
    return false;
  *remaining -= fields->count;
  unsigned needed = catalog->read_fact_count + fields->count;
  if (needed > *capacity) {
    unsigned expanded = *capacity ? 2u * *capacity : 8u;
    if (expanded < needed)
      expanded = needed;
    flow_read_target_fact_t *facts =
        realloc(catalog->read_facts, expanded * sizeof *facts);
    if (!facts)
      return true; /* Optional exact shape facts; unchanged fallback is safe. */
    catalog->read_facts = facts;
    *capacity = expanded;
  }
  flow_read_target_fact_t *facts = catalog->read_facts;
  catalog->read_fact_start[owner] = catalog->read_fact_count + 1u;
  catalog->read_fact_width[owner] = fields->count;
  for (unsigned j = 0; j < fields->count; ++j) {
    const shell_dep_read_literal_field_t *field = &fields->fields[j];
    uint8_t value = flow_catalog_pending_auxiliary(
        catalog, fields->bytes + field->offset, field->length, remaining, keys,
        used, key_capacity, base_count, actual_nodes);
    if (value == SHELL_FLOW_NO_OWNER)
      return false;
    facts[catalog->read_fact_count++] =
        (flow_read_target_fact_t){field->target_token, value};
  }
  return true;
}

/* A later same-name target wins, independently of whether that name was
 * the first field. Only actual decoded target spellings participate. */
static SHELL_NONNULL(1, 2, 4) uint8_t
    flow_read_target_fact(const shell_flow_literal_scalar_catalog_t *catalog,
                          const shell_dep_cmd_t *cmd, uint8_t owner,
                          const char *name, size_t length) {
  unsigned start = catalog->read_fact_start[owner];
  if (!start)
    return SHELL_FLOW_NO_OWNER;
  const flow_read_target_fact_t *facts = catalog->read_facts;
  for (unsigned j = catalog->read_fact_width[owner]; j; --j) {
    const flow_read_target_fact_t *fact = &facts[start + j - 2u];
    uint8_t token = fact->target_token;
    if (token >= cmd->token_count)
      continue;
    char actual[SHELL_SCALAR_OPERAND_BYTES];
    size_t width;
    if (shell_word_write_static_argument(cmd->tokens[token],
                                         cmd->token_lens[token], actual,
                                         sizeof actual, &width) &&
        width == length && !memcmp(actual, name, length))
      return fact->value <= SHELL_DEP_MAX_NODES
                 ? catalog->representatives[fact->value - 1u]
                 : fact->value;
  }
  return SHELL_FLOW_NO_OWNER;
}

bool shell_flow_literal_scalar_catalog_build_limited(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    shell_flow_literal_scalar_catalog_t *catalog, uint32_t *remaining) {
  catalog->materialized = NULL;
  catalog->read_facts = NULL;
  memset(catalog->read_dynamic_ifs, 0, sizeof catalog->read_dynamic_ifs);
  catalog->read_fact_count = 0u;
  catalog->read_value_count = 0u;
  memset(catalog->read_fact_start, 0, sizeof catalog->read_fact_start);
  memset(catalog->read_fact_width, 0, sizeof catalog->read_fact_width);
  unsigned read_capacity = 0u;
  catalog->target_count = 0u;
  catalog->target_overflow = false;
  catalog->copy_source_count = 0u;
  catalog->copy_source_overflow = false;
  catalog->contributors = NULL;
  catalog->contributor_count = 0u;
  memset(catalog->contributor_slot, 0, sizeof catalog->contributor_slot);
  memset(catalog->export_head, 0, sizeof catalog->export_head);
  memset(catalog->export_next, 0, sizeof catalog->export_next);
  memset(catalog->materialized_slot, 0, sizeof catalog->materialized_slot);
  memset(catalog->writes, 0, sizeof catalog->writes);
  catalog->assigned_read_failures = (shell_flow_owner_set_t){0};
  catalog->getopts_terminal_failures = (shell_flow_owner_set_t){0};
  catalog->fresh_getopts = (shell_flow_owner_set_t){0};
  memset(catalog->getopts_optarg, 0, sizeof catalog->getopts_optarg);
  memset(catalog->getopts_optind, 0, sizeof catalog->getopts_optind);
  catalog->getopts_parent_cursor = (shell_flow_owner_set_t){0};
  catalog->nullish_observers = (shell_flow_owner_set_t){0};
  catalog->multi_read_success = (shell_flow_owner_set_t){0};
  catalog->multi_read_assigned_failures = (shell_flow_owner_set_t){0};
  catalog->multi_read_unsplit = (shell_flow_owner_set_t){0};
  catalog->bound_printf = (shell_flow_owner_set_t){0};
  memset(catalog->copies, 0, sizeof catalog->copies);
  memset(catalog->equalities, 0, sizeof catalog->equalities);
  memset(catalog->peer_equalities, 0, sizeof catalog->peer_equalities);
  uint8_t *representatives = catalog->representatives;
  shell_dep_printf_assignment_request_t *writes = catalog->writes;
  shell_flow_owner_set_t prefixed = flow_scalar_prefixed_owners(dep);
  shell_flow_owner_set_t local_cursor = {0};
  for (uint16_t at = 0; at < flow->point_count; ++at)
    if (flow->points[at].kind == SHELL_FLOW_TEMP_OPTIND_SETUP)
      shell_flow_owner_insert(&local_cursor, flow->points[at].owner);
  for (uint32_t j = 0; j < dep->edge_count; ++j) {
    const shell_dep_edge_t *edge = &dep->edges[j];
    if (edge->type == SHELL_EDGE_ENV &&
        edge->flags == SHELL_DEP_EDGE_FLAG_ENV_PREFIX &&
        shell_flow_owner_contains(&local_cursor, edge->to) &&
        (dep->nodes[edge->from].type != SHELL_NODE_DOC ||
         !shell_dep_optind_reset_document(&dep->nodes[edge->from].doc)))
      local_cursor.bits[edge->to / 8u] &= (uint8_t)~(1u << (edge->to % 8u));
  }
  shell_flow_owner_set_t selected = {0}, captured = {0}, targets = {0};
  shell_flow_owner_set_t export_success = {0}, export_targets = {0},
                         failure_candidates = {0}, unset_success = {0};
  shell_flow_owner_set_t read_candidates = {0}, read_failure_candidates = {0};
  memset(representatives, SHELL_FLOW_NO_OWNER, SHELL_DEP_MAX_NODES);
  unsigned count = 0;
  for (uint16_t at = 0; at < flow->point_count; ++at) {
    const shell_flow_point_t *point = &flow->points[at];
    uint8_t doc = SHELL_FLOW_NO_OWNER;
    uint8_t target = SHELL_FLOW_NO_OWNER;
    if (point->kind == SHELL_FLOW_ENTRY_SCALAR_STORE)
      target = point->entry_scalar_document;
    else if (point->kind == SHELL_FLOW_JOB_CAPTURE)
      target = point->job_capture_document;
    else if (point->kind == SHELL_FLOW_CAPTURE_SUCCESS)
      target = point->capture_document;
    if (target < SHELL_DEP_MAX_NODES && target < dep->node_count)
      shell_flow_owner_insert(&targets, target);
    if (point->kind == SHELL_FLOW_ENTRY_SCALAR_STORE) {
      uint8_t alias = flow->entry_scalar_alias_value[point->owner];
      doc = alias ? alias - 1u : point->entry_scalar_document;
    } else if (point->kind == SHELL_FLOW_JOB_CAPTURE &&
               !dep->nodes[point->owner].cmd.status_job_handle_copy &&
               !dep->nodes[point->owner].cmd.status_last_job_capture) {
      doc = point->job_capture_document;
    }
    if (point->kind == SHELL_FLOW_CAPTURE_SUCCESS &&
        flow->capture_producer[point->owner]) {
      doc = flow->capture_producer[point->owner] - 1u;
      if (doc < SHELL_DEP_MAX_NODES && doc < dep->node_count)
        shell_flow_owner_insert(&captured, doc);
    }
    if ((point->kind == SHELL_FLOW_RETURN_SUCCESS ||
         point->kind == SHELL_FLOW_RETURN_FAILURE) &&
        dep->nodes[point->owner].type == SHELL_NODE_CMD) {
      const shell_dep_cmd_t *cmd = &dep->nodes[point->owner].cmd;
      unsigned framing = shell_flow_read_process_framing(flow, point->owner);
      bool failure = point->kind == SHELL_FLOW_RETURN_FAILURE;
      shell_dep_read_target_index_t read_targets;
      bool multiple = failure &&
                      shell_dep_read_static_target_index(cmd, &read_targets) &&
                      read_targets.count > 1u;
      bool assigned =
          failure &&
          (cmd->read_plain_target_argument || multiple ||
           shell_dep_read_implicit_reply_effect(cmd) ==
               SHELL_DEP_READ_SCALAR_REPLACE) &&
          (cmd->read_outcomes & SHELL_DEP_READ_ASSIGNED_FAILURE) &&
          !(cmd->read_outcomes &
            (SHELL_DEP_READ_UNASSIGNED_FAILURE | SHELL_DEP_READ_UNPROVED)) &&
          (cmd->read_input_origin_local ||
           framing == SHELL_FLOW_READ_FRAMING_PARTIAL ||
           framing == SHELL_FLOW_READ_FRAMING_EMPTY);
      if ((!failure || assigned) && !cmd->status_pipeline &&
          !cmd->backgrounded &&
          (!cmd->has_redirections ||
           shell_dep_literal_setup_preserves_scalars(cmd) ||
           (cmd->status_file_redirections && cmd->read_input_origin_local) ||
           framing == SHELL_FLOW_READ_FRAMING_COMPLETE || assigned) &&
          !(cmd->group_kinds & SHELL_GROUP_SUBSHELL) &&
          (!shell_flow_owner_contains(&prefixed, point->owner) ||
           shell_flow_owner_contains(&local_cursor, point->owner))) {
        if (!failure && (cmd->read_outcomes & SHELL_DEP_READ_SUCCESS))
          shell_flow_owner_insert(&read_candidates, point->owner);
        if (multiple && assigned)
          shell_flow_owner_insert(&read_failure_candidates, point->owner);
        uint16_t operation = shell_dep_env_operation(cmd->status_env);
        if (!failure && operation == SHELL_DEP_ENV_UNSET)
          shell_flow_owner_insert(&unset_success, point->owner);
        if (!failure && (operation == SHELL_DEP_ENV_EXPORT ||
                         operation == SHELL_DEP_ENV_REMOVE_EXPORT))
          shell_flow_owner_insert(&export_success, point->owner);
        else {
          doc = point->owner;
          if (assigned)
            shell_flow_owner_insert(&failure_candidates, doc);
        }
      }
    }
    if ((point->kind == SHELL_FLOW_PREDICATE ||
         point->kind == SHELL_FLOW_RETURN_SUCCESS ||
         point->kind == SHELL_FLOW_RETURN_FAILURE) &&
        point->owner < dep->node_count &&
        dep->nodes[point->owner].type == SHELL_NODE_CMD &&
        !catalog->peer_equalities[point->owner].left) {
      shell_dep_scalar_comparison_t peer;
      if (flow_passive_peer_equality(&dep->nodes[point->owner].cmd, &peer))
        catalog->peer_equalities[point->owner] = peer;
    }
    if ((point->kind == SHELL_FLOW_PREDICATE ||
         point->kind == SHELL_FLOW_RETURN_FAILURE) &&
        point->owner < dep->node_count &&
        dep->nodes[point->owner].type == SHELL_NODE_CMD) {
      shell_dep_scalar_string_test_t presence;
      if (shell_dep_scalar_string_test(&dep->nodes[point->owner].cmd,
                                       &presence) &&
          (presence.empty_return == SHELL_DEP_RETURN_SUCCESS ||
           presence.empty_return == SHELL_DEP_RETURN_FAILURE))
        shell_flow_owner_insert(&catalog->nullish_observers, point->owner);
      const char *name;
      size_t length;
      if (shell_dep_scalar_string_test_name(&dep->nodes[point->owner].cmd,
                                            &name, &length))
        doc = point->owner;
    }
    if (doc >= SHELL_DEP_MAX_NODES || doc >= dep->node_count ||
        shell_flow_owner_contains(&selected, doc))
      continue;
    shell_flow_owner_insert(&selected, doc);
    if (dep->nodes[doc].type == SHELL_NODE_DOC)
      representatives[doc] = doc + 1u;
    ++count;
  }
  /* Reuse the actual assignment document identities, not another
   * owner/name/value table or a decoded copy of the builtin argv. */
  for (uint32_t j = 0; j < dep->edge_count; ++j) {
    const shell_dep_edge_t *edge = &dep->edges[j];
    if (edge->type != SHELL_EDGE_ENV || edge->flags ||
        !shell_flow_owner_contains(&export_success, edge->to) ||
        dep->nodes[edge->from].type != SHELL_NODE_DOC)
      continue;
    const shell_dep_doc_t *doc = &dep->nodes[edge->from].doc;
    if (doc->kind != SHELL_DOC_ENVVAR || doc->flags || !doc->name ||
        !shell_dep_env_owns_assignment(&dep->nodes[edge->to].cmd, doc->name,
                                       doc->name_len) ||
        shell_flow_owner_contains(&export_targets, edge->from))
      continue;
    uint8_t source = (uint8_t)edge->from;
    catalog->export_next[source] = catalog->export_head[edge->to];
    catalog->export_head[edge->to] = source + 1u;
    shell_flow_owner_insert(&export_targets, source);
    shell_flow_owner_insert(&targets, source);
    if (!shell_flow_owner_contains(&selected, source)) {
      shell_flow_owner_insert(&selected, source);
      representatives[source] = source + 1u;
      ++count;
    }
  }
  /* Reuse the same parent cursor census as the fresh-batch effect, once
   * for an actual selected parser cohort. No per-name cursor traversal. */
  shell_flow_owner_set_t fresh_options = {0};
  bool needs_cursor = false;
  for (uint8_t owner = shell_flow_owner_next(&selected, 0u);
       owner != SHELL_FLOW_NO_OWNER;
       owner = shell_flow_owner_next(&selected, (uint8_t)(owner + 1u))) {
    if (dep->nodes[owner].type != SHELL_NODE_CMD)
      continue;
    shell_dep_getopts_form_t form =
        shell_dep_getopts_form(&dep->nodes[owner].cmd);
    if (form == SHELL_DEP_GETOPTS_EXPLICIT ||
        form == SHELL_DEP_GETOPTS_POSITIONAL) {
      needs_cursor = true;
      break;
    }
  }
  shell_flow_point_set_t cursor_reached = {0};
  shell_flow_schedule_t cursor_schedule;
  if (needs_cursor) {
    uint32_t charge = 4u * flow->point_count;
    if (charge > *remaining)
      return false;
    *remaining -= charge;
    shell_flow_forward_index(flow, SHELL_FLOW_ENTRY_ID, &cursor_reached);
    shell_flow_getopts_fresh_batches(dep, flow, &cursor_reached,
                                     &fresh_options);
    shell_flow_schedule_build(flow, &cursor_reached, &cursor_schedule);
  }
  shell_flow_positional_frame_t positional[SHELL_DEP_MAX_NODES];
  for (uint8_t owner = 0; owner < dep->node_count; ++owner)
    positional[owner] =
        (shell_flow_positional_frame_t){.owner = SHELL_FLOW_NO_OWNER,
                                        .skipped = 0u,
                                        .count = UINT8_MAX,
                                        .maximum = UINT8_MAX};
  bool needs_positional = false;
  if (needs_cursor)
    for (uint8_t owner = 0; owner < dep->node_count; ++owner)
      if (dep->nodes[owner].type == SHELL_NODE_CMD) {
        unsigned first, fixed, vectors;
        needs_positional |=
            shell_dep_getopts_form(&dep->nodes[owner].cmd) ==
                SHELL_DEP_GETOPTS_POSITIONAL ||
            shell_dep_getopts_explicit_vector_data(&dep->nodes[owner].cmd,
                                                   &first, &fixed, &vectors);
      }
  if (needs_positional) {
    uint32_t charge = 5u * flow->point_count + dep->node_count;
    if (charge > *remaining)
      return false;
    *remaining -= charge;
    if (!shell_flow_positional_frames_limited(dep, flow, &cursor_schedule,
                                              positional, remaining))
      return false;
  }
  shell_flow_owner_set_t cursor_excluded = prefixed;
  for (uint16_t at = 0; at < flow->point_count; ++at)
    if (flow->points[at].kind == SHELL_FLOW_TEMP_OPTIND_SETUP)
      shell_flow_owner_insert(&cursor_excluded, flow->points[at].owner);
  shell_dep_getopts_cursor_t progress[SHELL_DEP_MAX_NODES] = {0};
  if (needs_cursor &&
      !flow_getopts_progress_limited(dep, flow, &cursor_schedule, positional,
                                     &fresh_options, &cursor_excluded, progress,
                                     remaining))
    return false;
  catalog->fresh_getopts = fresh_options;
  for (uint8_t owner = shell_flow_owner_next(&selected, 0u);
       owner != SHELL_FLOW_NO_OWNER;
       owner = shell_flow_owner_next(&selected, (uint8_t)(owner + 1u))) {
    const char *name;
    size_t width;
    if (dep->nodes[owner].type == SHELL_NODE_CMD &&
        !shell_flow_owner_contains(&cursor_excluded, owner) &&
        shell_dep_getopts_ordinary_target(&dep->nodes[owner].cmd, &name,
                                          &width))
      shell_flow_owner_insert(&catalog->getopts_parent_cursor, owner);
  }
  unsigned key_capacity = count;
  flow_literal_value_key_t *keys = count ? malloc(count * sizeof(*keys)) : NULL;
  if (keys) {
    unsigned used = 0;
    for (uint8_t doc = shell_flow_owner_next(&selected, 0u);
         doc != SHELL_FLOW_NO_OWNER;
         doc = shell_flow_owner_next(&selected, (uint8_t)(doc + 1u))) {
      size_t length;
      bool exact, primary_recorded = false;
      if (dep->nodes[doc].type == SHELL_NODE_DOC) {
        exact = shell_dep_doc_write_exact_scalar_value(
            &dep->nodes[doc].doc, keys[used].bytes, sizeof keys[used].bytes,
            &length);
      } else if (shell_flow_owner_contains(&captured, doc)) {
        exact = flow_literal_captured_bytes(dep, doc, keys[used].bytes,
                                            sizeof keys[used].bytes, &length);
      } else {
        shell_dep_getopts_fresh_result_t option;
        exact = shell_flow_owner_contains(&fresh_options, doc) &&
                (positional[doc].owner != SHELL_FLOW_NO_OWNER &&
                         shell_dep_getopts_form(&dep->nodes[doc].cmd) ==
                             SHELL_DEP_GETOPTS_POSITIONAL
                     ? shell_dep_getopts_fresh_positional_result(
                           &dep->nodes[doc].cmd,
                           &dep->nodes[positional[doc].owner].cmd,
                           positional[doc].skipped, &option)
                     : shell_dep_getopts_fresh_literal_result(
                           &dep->nodes[doc].cmd, &option)) &&
                (option.raw_return == SHELL_DEP_RETURN_SUCCESS ||
                 option.raw_return == SHELL_DEP_RETURN_FAILURE);
        unsigned actual_count =
            needs_positional ? flow_getopts_actual_count(&dep->nodes[doc].cmd,
                                                         positional[doc])
                             : UINT8_MAX;
        if (!exact && actual_count != UINT8_MAX &&
            shell_flow_owner_contains(&fresh_options, doc)) {
          flow_getopts_actual_data_t actual = {
              dep,  flow, &cursor_schedule, positional, remaining, doc, false,
              NULL, NULL, {.count = 0u}};
          exact = shell_dep_getopts_reached_result_at(
              &dep->nodes[doc].cmd, actual_count, flow_getopts_actual_data_read,
              flow_getopts_actual_optstring_read, &actual,
              (shell_dep_getopts_cursor_t){0u, 1u}, &option);
          if (actual.limited) {
            free(keys);
            return false;
          }
        }
        if (!exact && progress[doc].offset) {
          const shell_dep_cmd_t *setter =
              positional[doc].owner != SHELL_FLOW_NO_OWNER &&
                      shell_dep_getopts_form(&dep->nodes[doc].cmd) ==
                          SHELL_DEP_GETOPTS_POSITIONAL
                  ? &dep->nodes[positional[doc].owner].cmd
                  : NULL;
          if (!setter && actual_count != UINT8_MAX) {
            flow_getopts_actual_data_t actual = {
                dep,  flow, &cursor_schedule, positional, remaining, doc, false,
                NULL, NULL, {.count = 0u}};
            exact = shell_dep_getopts_reached_result_at(
                &dep->nodes[doc].cmd, actual_count,
                flow_getopts_actual_data_read,
                flow_getopts_actual_optstring_read, &actual, progress[doc],
                &option);
            if (actual.limited) {
              free(keys);
              return false;
            }
          } else
            exact = shell_dep_getopts_literal_result_at(
                &dep->nodes[doc].cmd, setter, positional[doc].skipped,
                progress[doc], &option);
        }
        if (exact) {
          writes[doc] = option.target;
          catalog->getopts_optarg[doc] = flow_getopts_optarg_token(&option);
          keys[used].bytes[0] = (char)option.option;
          keys[used].document = doc;
          keys[used++].length = 1u;
          length = 1u;
          primary_recorded = true;
          if (option.optarg_bytes_known) {
            uint8_t value = flow_catalog_pending_auxiliary(
                catalog, option.optarg_bytes, option.optarg_length, remaining,
                &keys, &used, &key_capacity, count, dep->node_count);
            if (value == SHELL_FLOW_NO_OWNER) {
              free(keys);
              return false;
            }
            catalog->getopts_optarg[doc] = value;
          }
          if (shell_flow_owner_contains(&catalog->getopts_parent_cursor, doc)) {
            char decimal[3];
            size_t digits = flow_getopts_cursor_decimal(decimal, option.next);
            uint8_t value = flow_catalog_pending_auxiliary(
                catalog, decimal, digits, remaining, &keys, &used,
                &key_capacity, count, dep->node_count);
            if (value == SHELL_FLOW_NO_OWNER) {
              free(keys);
              return false;
            }
            catalog->getopts_optind[doc] = value;
          }
          if (option.raw_return == SHELL_DEP_RETURN_FAILURE)
            shell_flow_owner_insert(&catalog->getopts_terminal_failures, doc);
        } else
          exact = shell_dep_printf_literal_assignment_bytes(
              dep, doc, &writes[doc], keys[used].bytes, sizeof keys[used].bytes,
              &length);
      }
      bool read_projected = false;
      if (!exact &&
          (shell_flow_owner_contains(&read_candidates, doc) ||
           shell_flow_owner_contains(&read_failure_candidates, doc))) {
        const shell_dep_cmd_t *cmd = &dep->nodes[doc].cmd;
        shell_dep_read_target_index_t targets;
        shell_dep_read_literal_fields_t frame;
        if (shell_dep_read_static_target_index(cmd, &targets) &&
            targets.count > 1u &&
            shell_dep_read_local_literal_fields(dep, doc, &frame) &&
            (frame.complete
                 ? shell_flow_owner_contains(&read_candidates, doc)
                 : shell_flow_owner_contains(&read_failure_candidates, doc))) {
          read_projected = true;
          shell_dep_read_literal_value_t primary;
          exact = shell_dep_read_literal_fields_primary(
              cmd, &frame, &primary, keys[used].bytes, sizeof keys[used].bytes,
              &length);
          if (exact) {
            keys[used].document = doc;
            keys[used++].length = (uint16_t)length;
            primary_recorded = true;
          }
          if (!flow_catalog_read_facts(catalog, doc, &frame, &read_capacity,
                                       remaining, &keys, &used, &key_capacity,
                                       count, dep->node_count)) {
            free(keys);
            return false;
          }
          if (exact) {
            writes[doc] = (shell_dep_printf_assignment_request_t){
                primary.name, primary.name_length};
            if (!frame.complete)
              shell_flow_owner_insert(&catalog->assigned_read_failures, doc);
          }
        }
      }
      if (!exact && !read_projected && dep->nodes[doc].type == SHELL_NODE_CMD &&
          !shell_flow_owner_contains(&captured, doc) &&
          (dep->nodes[doc].cmd.read_plain_target_argument ||
           shell_dep_read_implicit_reply_effect(&dep->nodes[doc].cmd) ==
               SHELL_DEP_READ_SCALAR_EMPTY ||
           dep->nodes[doc].cmd.read_input_origin_local ||
           shell_flow_read_process_framing(flow, doc) ==
               SHELL_FLOW_READ_FRAMING_COMPLETE))
        exact =
            flow_literal_read_bytes(dep, doc, &writes[doc], keys[used].bytes,
                                    sizeof keys[used].bytes, &length);
      if (!exact && !read_projected &&
          shell_flow_owner_contains(&failure_candidates, doc) &&
          flow_literal_read_assigned_failure_bytes(
              dep, doc, &writes[doc], keys[used].bytes, sizeof keys[used].bytes,
              &length)) {
        exact = true;
        shell_flow_owner_insert(&catalog->assigned_read_failures, doc);
      }
      if (!exact && dep->nodes[doc].type == SHELL_NODE_CMD &&
          !shell_flow_owner_contains(&captured, doc))
        exact = shell_dep_scalar_equality_witness_bytes(
            &dep->nodes[doc].cmd, &catalog->equalities[doc], keys[used].bytes,
            sizeof keys[used].bytes, &length);
      if (!exact) {
        if (dep->nodes[doc].type == SHELL_NODE_CMD &&
            !shell_flow_owner_contains(&captured, doc)) {
          const shell_dep_cmd_t *cmd = &dep->nodes[doc].cmd;
          if (shell_dep_read_implicit_reply_effect(cmd) ==
                  SHELL_DEP_READ_SCALAR_REPLACE &&
              (cmd->read_outcomes & SHELL_DEP_READ_SUCCESS)) {
            writes[doc] = (shell_dep_printf_assignment_request_t){"REPLY", 5u};
            continue;
          }
          const char *target;
          size_t width;
          if (shell_dep_read_plain_target(cmd, &target, &width) &&
              shell_builtin_plain_scalar_name(target, width)) {
            bool assigned_failure =
                shell_flow_owner_contains(&failure_candidates, doc);
            if ((cmd->read_outcomes & SHELL_DEP_READ_SUCCESS) ||
                assigned_failure) {
              writes[doc] =
                  (shell_dep_printf_assignment_request_t){target, width};
              if (assigned_failure)
                shell_flow_owner_insert(&catalog->assigned_read_failures, doc);
              continue;
            }
          }
          if (shell_dep_getopts_ordinary_target(cmd, &target, &width)) {
            writes[doc] =
                (shell_dep_printf_assignment_request_t){target, width};
            continue;
          }
          shell_dep_printf_scalar_ref_t dynamic;
          if (!shell_dep_printf_scalar_copy_request(dep, doc, &writes[doc],
                                                    &catalog->copies[doc]) &&
              (shell_dep_printf_passive_assignment_request(dep, doc,
                                                           &writes[doc]) ||
               shell_dep_printf_dynamic_assignment_source(dep, doc, &dynamic)))
            shell_flow_owner_insert(&catalog->bound_printf, doc);
        }
        continue;
      }
      if (!primary_recorded) {
        keys[used].document = doc;
        keys[used++].length = (uint16_t)length;
      }
    }
    qsort(keys, used, sizeof(*keys), flow_literal_value_compare);
    unsigned unique = 0;
    for (unsigned first = 0, end; first < used; first = end) {
      uint8_t representative = keys[first].document;
      for (end = first + 1u;
           end < used && !flow_literal_value_compare(&keys[first], &keys[end]);
           ++end)
        if (keys[end].document < representative)
          representative = keys[end].document;
      for (unsigned j = first; j < end; ++j) {
        representatives[keys[j].document] = representative + 1u;
        catalog->materialized_slot[keys[j].document] = unique + 1u;
      }
      keys[unique++] = keys[first];
    }
    for (uint8_t owner = 0; owner < dep->node_count; ++owner) {
      uint8_t value = catalog->getopts_optarg[owner];
      if (value && value <= SHELL_DEP_MAX_NODES)
        catalog->getopts_optarg[owner] = representatives[value - 1u];
      value = catalog->getopts_optind[owner];
      if (value && value <= SHELL_DEP_MAX_NODES)
        catalog->getopts_optind[owner] = representatives[value - 1u];
    }
    if (unique) {
      flow_literal_value_key_t *compact = realloc(keys, unique * sizeof *keys);
      catalog->materialized = compact ? compact : keys;
    } else
      free(keys);
  }
  /* Destination identity is independent of literal value classes.
   * Each retained document or modeled command contributes at most one
   * name, including a copy whose value comes from another source. */
  for (uint8_t owner = 0; owner < dep->node_count; ++owner) {
    const char *name = NULL;
    size_t width = 0u;
    if (shell_flow_owner_contains(&targets, owner)) {
      name = dep->nodes[owner].doc.name;
      width = dep->nodes[owner].doc.name_len;
    } else if (writes[owner].name) {
      name = writes[owner].name;
      width = writes[owner].name_length;
    } else if (catalog->equalities[owner].name) {
      name = catalog->equalities[owner].name;
      width = catalog->equalities[owner].name_length;
    }
    if (name)
      catalog->target[catalog->target_count++] =
          (shell_dep_printf_scalar_ref_t){name, width};
    const shell_dep_scalar_comparison_t *peer =
        &catalog->peer_equalities[owner];
    if (peer->left) {
      catalog->target[catalog->target_count++] =
          (shell_dep_printf_scalar_ref_t){peer->left, peer->left_length};
      catalog->target[catalog->target_count++] =
          (shell_dep_printf_scalar_ref_t){peer->right, peer->right_length};
    }
  }
  for (uint8_t owner = 0; owner < dep->node_count; ++owner) {
    shell_dep_scalar_string_test_t presence;
    if (dep->nodes[owner].type == SHELL_NODE_CMD &&
        shell_dep_scalar_string_test(&dep->nodes[owner].cmd, &presence) &&
        (presence.empty_return == SHELL_DEP_RETURN_SUCCESS ||
         presence.empty_return == SHELL_DEP_RETURN_FAILURE))
      flow_catalog_add_target_name(catalog, presence.name,
                                   presence.name_length);
  }
  for (uint8_t owner = 0; owner < dep->node_count; ++owner) {
    const char *name;
    size_t width;
    bool success;
    if (dep->nodes[owner].type == SHELL_NODE_CMD &&
        shell_dep_scalar_presence_test(&dep->nodes[owner].cmd, &name, &width,
                                       &success))
      flow_catalog_add_target_name(catalog, name, width);
  }
  for (uint8_t owner = 0; owner < dep->node_count; ++owner) {
    shell_dep_scalar_length_test_t test;
    if (dep->nodes[owner].type == SHELL_NODE_CMD &&
        shell_dep_scalar_length_test(&dep->nodes[owner].cmd, &test))
      flow_catalog_add_target_name(catalog, test.name, test.name_length);
  }
  /* Actual selected static destination occurrences share the same target
   * census. A noncontiguous spelling makes the census conservative, not
   * the actual selected-name query opaque. */
  shell_flow_owner_set_t read_owners = read_candidates;
  for (unsigned j = 0; j < sizeof(read_owners.bits); ++j)
    read_owners.bits[j] |= read_failure_candidates.bits[j];
  for (uint8_t owner = shell_flow_owner_next(&read_owners, 0u);
       owner != SHELL_FLOW_NO_OWNER;
       owner = shell_flow_owner_next(&read_owners, (uint8_t)(owner + 1u))) {
    const shell_dep_cmd_t *cmd = &dep->nodes[owner].cmd;
    shell_dep_read_target_index_t targets;
    if (!catalog->materialized_slot[owner] &&
        !catalog->read_fact_start[owner] &&
        shell_dep_read_static_target_index(cmd, &targets) &&
        (targets.count > 1u || writes[owner].name)) {
      const shell_dep_doc_t *ifs =
          shell_dep_read_temporary_ifs_document(dep, owner);
      if (ifs && ifs->value && ifs->value_len &&
          shell_word_passive_assignment_value(ifs->value, ifs->value_len)) {
        shell_word_reference_set_t refs;
        if (shell_word_collect_assignment_copy_references(
                ifs->value, ifs->value_len, &refs) ==
                SHELL_WORD_REFERENCES_COMPLETE &&
            refs.count) {
          /* The graph node array is a bounded census; the returned doc is
           * a member of its tagged union, not the start of the node. */
          for (uint8_t source = 0; source < dep->node_count; ++source)
            if (dep->nodes[source].type == SHELL_NODE_DOC &&
                &dep->nodes[source].doc == ifs) {
              catalog->read_dynamic_ifs[owner] = source + 1u;
              break;
            }
        }
      }
    }
    if (!shell_dep_read_static_target_index(cmd, &targets) ||
        targets.count < 2u)
      continue;
    if (shell_flow_owner_contains(&read_candidates, owner))
      shell_flow_owner_insert(&catalog->multi_read_success, owner);
    if (shell_flow_owner_contains(&read_failure_candidates, owner))
      shell_flow_owner_insert(&catalog->multi_read_assigned_failures, owner);
    for (uint16_t j = 0; j < targets.count; ++j) {
      uint8_t token = targets.tokens[j];
      const char *name = cmd->tokens[token];
      size_t width = cmd->token_lens[token];
      if (width >= 2u && (name[0] == '\'' || name[0] == '"') &&
          name[width - 1u] == name[0]) {
        ++name;
        width -= 2u;
      }
      if (shell_word_scalar_name(name, width))
        flow_catalog_add_target_name(catalog, name, width);
      else
        catalog->target_overflow = true;
    }
  }
  shell_flow_owner_set_t ambiguous_ifs = {0};
  for (uint32_t j = 0; j < dep->edge_count; ++j) {
    const shell_dep_edge_t *edge = &dep->edges[j];
    if (!shell_flow_owner_contains(&read_owners, edge->to) ||
        !shell_dep_read_empty_ifs_prefix(&dep->nodes[edge->from],
                                         &dep->nodes[edge->to], edge))
      continue;
    if (shell_flow_owner_contains(&catalog->multi_read_unsplit, edge->to))
      shell_flow_owner_insert(&ambiguous_ifs, edge->to);
    shell_flow_owner_insert(&catalog->multi_read_unsplit, edge->to);
  }
  for (unsigned j = 0; j < sizeof(ambiguous_ifs.bits); ++j)
    catalog->multi_read_unsplit.bits[j] &= (uint8_t)~ambiguous_ifs.bits[j];
  for (uint8_t owner = shell_flow_owner_next(&read_owners, 0u);
       owner != SHELL_FLOW_NO_OWNER;
       owner = shell_flow_owner_next(&read_owners, (uint8_t)(owner + 1u)))
    if (shell_dep_read_exact_count_ignores_ifs(dep, owner))
      shell_flow_owner_insert(&catalog->multi_read_unsplit, owner);
  for (uint8_t owner = 0; owner < dep->node_count; ++owner) {
    const char *name;
    size_t width;
    if (catalog->writes[owner].name &&
        dep->nodes[owner].type == SHELL_NODE_CMD &&
        shell_dep_getopts_ordinary_target(&dep->nodes[owner].cmd, &name,
                                          &width)) {
      flow_catalog_add_target_name(catalog, "OPTARG", 6u);
      flow_catalog_add_target_name(catalog, "OPTIND", 6u);
      break;
    }
  }
  catalog->unset_writers = unset_success;
  for (uint8_t owner = shell_flow_owner_next(&unset_success, 0u);
       owner != SHELL_FLOW_NO_OWNER;
       owner = shell_flow_owner_next(&unset_success, (uint8_t)(owner + 1u))) {
    const shell_dep_cmd_t *cmd = &dep->nodes[owner].cmd;
    for (uint32_t j = shell_dep_env_operand_index(cmd, cmd->status_env);
         j < cmd->token_count; ++j)
      flow_catalog_add_target_name(catalog, cmd->tokens[j], cmd->token_lens[j]);
  }
  catalog->target_count =
      flow_scalar_names_unique(catalog->target, catalog->target_count);
  for (uint8_t owner = 0; owner < dep->node_count; ++owner) {
    const char *name;
    size_t length;
    if (shell_flow_owner_contains(&targets, owner)) {
      const shell_dep_doc_t *doc = &dep->nodes[owner].doc;
      if (shell_dep_job_copy_document(doc, &name, &length)) {
        flow_catalog_add_copy_source(catalog, name, length);
        continue;
      }
      shell_word_reference_set_t refs;
      if (!doc->value ||
          shell_word_collect_assignment_copy_references(
              doc->value, doc->value_len, &refs) !=
              SHELL_WORD_REFERENCES_COMPLETE ||
          !refs.count)
        continue;
      flow_catalog_add_contributors(dep, catalog, owner, &refs);
    } else if (catalog->copies[owner].name)
      flow_catalog_add_copy_source(catalog, catalog->copies[owner].name,
                                   catalog->copies[owner].length);
    else if (writes[owner].name && dep->nodes[owner].type == SHELL_NODE_CMD)
      flow_catalog_add_printf_contributors(dep, catalog, owner);
  }
  /* A complete value render may identify additional actual contributors.
   * Finish their source census before publishing the immutable catalog. */
  bool complete =
      flow_catalog_materialize_stores(dep, flow, catalog, remaining);
  catalog->copy_source_count = flow_scalar_names_unique(
      catalog->copy_source, catalog->copy_source_count);
  return complete;
}

void shell_flow_literal_scalar_catalog_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    shell_flow_literal_scalar_catalog_t *catalog) {
  uint32_t remaining = UINT32_MAX;
  (void)shell_flow_literal_scalar_catalog_build_limited(dep, flow, catalog,
                                                        &remaining);
}

void shell_flow_literal_scalar_catalog_destroy(
    shell_flow_literal_scalar_catalog_t *catalog) {
  free(catalog->read_facts);
  catalog->read_facts = NULL;
  free(catalog->contributors);
  catalog->contributors = NULL;
  free(catalog->materialized);
  catalog->materialized = NULL;
}

bool shell_flow_literal_scalar_catalog_bytes(
    const shell_flow_literal_scalar_catalog_t *catalog, uint8_t source,
    const char **bytes, size_t *length) {
  if (!catalog->materialized || source >= SHELL_DEP_MAX_NODES ||
      !catalog->materialized_slot[source])
    return false;
  const flow_literal_value_key_t *keys = catalog->materialized;
  const flow_literal_value_key_t *key =
      &keys[catalog->materialized_slot[source] - 1u];
  *bytes = key->bytes;
  *length = key->length;
  return true;
}

bool shell_flow_literal_scalar_catalog_printf_target(
    const shell_flow_literal_scalar_catalog_t *catalog, uint8_t owner,
    const char **name, size_t *length) {
  if (owner >= SHELL_DEP_MAX_NODES ||
      !shell_flow_owner_contains(&catalog->bound_printf, owner) ||
      !catalog->writes[owner].name)
    return false;
  *name = catalog->writes[owner].name;
  *length = catalog->writes[owner].name_length;
  return true;
}

bool shell_flow_literal_scalar_catalog_has_target(
    const shell_flow_literal_scalar_catalog_t *catalog, const char *name,
    size_t length) {
  shell_dep_printf_scalar_ref_t key = {name, length};
  return catalog->target_overflow ||
         bsearch(&key, catalog->target, catalog->target_count,
                 sizeof catalog->target[0], flow_scalar_target_compare) != NULL;
}

bool shell_flow_literal_scalar_catalog_has_copy_source(
    const shell_flow_literal_scalar_catalog_t *catalog, const char *name,
    size_t length) {
  shell_dep_printf_scalar_ref_t key = {name, length};
  return catalog->copy_source_overflow ||
         bsearch(&key, catalog->copy_source, catalog->copy_source_count,
                 sizeof catalog->copy_source[0],
                 flow_scalar_target_compare) != NULL;
}

void shell_flow_saved_decimal_capture_sources(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule, const uint16_t *register_origins,
    const char *name, size_t length, shell_flow_capture_source_t *out) {
  shell_flow_point_set_t barriers = {0};
  uint16_t labels[SHELL_FLOW_MAX_POINTS] = {0};
  uint16_t origins[SHELL_FLOW_MAX_POINTS];
  _Static_assert(2u * SHELL_DEP_MAX_NODES < SHELL_FLOW_MIXED_ORIGIN,
                 "packed capture labels must be disjoint from flow sentinels");
  for (uint16_t at = 0; at < flow->point_count; ++at) {
    const shell_flow_point_t *point = &flow->points[at];
    if (flow_job_clobbers_scalar(dep, point, name, length) ||
        point->kind == SHELL_FLOW_SCOPE_ENTRY ||
        point->kind == SHELL_FLOW_SCOPE_RESTORE ||
        point->kind == SHELL_FLOW_FILE_SETUP ||
        point->kind == SHELL_FLOW_PIPELINE_STATUS) {
      shell_flow_point_insert(&barriers, at);
    } else if (point->kind == SHELL_FLOW_PREDICATE) {
      const shell_dep_cmd_t *cmd = &dep->nodes[point->owner].cmd;
      if (cmd->conditional_predicate == SHELL_CONDITIONAL_DECIMAL_CAPTURE ||
          shell_dep_flow_passive_scalar_predicate(cmd))
        continue;
      shell_flow_point_insert(&barriers, at);
    } else {
      continue;
    }
    labels[at] = SHELL_FLOW_MIXED_ORIGIN;
    if (point->kind != SHELL_FLOW_DECIMAL_CAPTURE_SAVE)
      continue;
    uint16_t from = register_origins[at];
    if (from >= flow->point_count ||
        flow->points[from].kind != SHELL_FLOW_PREDICATE)
      continue;
    uint8_t owner = flow->points[from].owner;
    unsigned slot;
    if (dep->nodes[owner].cmd.conditional_predicate ==
            SHELL_CONDITIONAL_DECIMAL_CAPTURE &&
        shell_dep_decimal_capture_save_document(
            &dep->nodes[point->decimal_capture_document].doc, &slot))
      labels[at] = (uint16_t)(2u * owner + slot);
  }
  /* A store's logical label is the producer and slot, not the syntactic
   * store point. Distinct branches can agree without merging different
   * captures or losing the pre-store failure lane. */
  flow_barrier_index(flow, schedule, SHELL_FLOW_ENTRY_ID, &barriers, origins,
                     labels);
  for (uint16_t at = 0; at < flow->point_count; ++at) {
    uint16_t origin = origins[at];
    out[at] = origin >= SHELL_FLOW_MIXED_ORIGIN
                  ? (shell_flow_capture_source_t){.owner = SHELL_FLOW_NO_OWNER}
                  : (shell_flow_capture_source_t){(uint8_t)(origin / 2u),
                                                  (uint8_t)(origin % 2u)};
  }
}

/* Observe the named binding without treating expansion as a store. A
 * completed copy has a different transfer law for unset/nullish input. */
static SHELL_NONNULL(1, 2, 6) uint8_t
    flow_named_scalar_binding_token(const flow_job_state_t *state,
                                    const char *name, size_t length,
                                    uint16_t attributes, uint8_t saved,
                                    const uint8_t *copy) {
  if (state->protected_name && length == state->protected_length &&
      !memcmp(name, state->protected_name, length))
    return FLOW_JOB_PROTECTED_ORIGIN_TOKEN;
  if (length == state->length && !memcmp(name, state->name, length))
    return attributes & 1u ? SHELL_FLOW_NO_OWNER : saved;
  for (unsigned j = 0; j < state->copy_count; ++j)
    if (length == state->copy[j].length &&
        !memcmp(name, state->copy[j].name, length))
      return attributes & (2u << j) ? SHELL_FLOW_NO_OWNER : copy[j];
  return SHELL_FLOW_NO_OWNER;
}

static SHELL_NONNULL(1, 2, 6) uint8_t
    flow_named_scalar_transfer(const flow_job_state_t *state, const char *name,
                               size_t length, uint16_t attributes,
                               uint8_t saved, const uint8_t *copy) {
  uint8_t token = flow_named_scalar_binding_token(state, name, length,
                                                  attributes, saved, copy);
  return token == FLOW_SCALAR_UNSET_TOKEN || token == FLOW_SCALAR_NULLISH_TOKEN
             ? SHELL_FLOW_NO_OWNER
             : token;
}

static SHELL_NONNULL(1, 2, 6) uint8_t
    flow_composed_origin(const shell_dep_graph_t *dep,
                         const flow_job_state_t *state, uint8_t document,
                         uint16_t attributes, uint8_t saved,
                         const uint8_t *copy) {
  if (!state->literal_catalog || !state->protected_name)
    return SHELL_FLOW_NO_OWNER;
  const flow_catalog_contributor_set_t *set =
      flow_catalog_contributors(state->literal_catalog, document);
  if (!set)
    return SHELL_FLOW_NO_OWNER;
  for (uint8_t j = 0; j < set->refs.count; ++j)
    if (flow_named_scalar_transfer(state,
                                   flow_contributor_name(dep, document, set, j),
                                   set->refs.spans[j].length, attributes, saved,
                                   copy) == FLOW_JOB_PROTECTED_ORIGIN_TOKEN)
      return FLOW_JOB_PROTECTED_ORIGIN_TOKEN;
  return SHELL_FLOW_NO_OWNER;
}

static SHELL_NONNULL(1, 2) bool flow_scalar_equality_edge(
    const shell_dep_graph_t *dep, const shell_flow_point_t *point, uint8_t edge,
    bool equal_on_success) {
  if (point->kind == SHELL_FLOW_RETURN_SUCCESS)
    return equal_on_success;
  if (point->kind == SHELL_FLOW_RETURN_FAILURE)
    return !equal_on_success;
  if (point->kind != SHELL_FLOW_PREDICATE)
    return false;
  bool normalized =
      equal_on_success != dep->nodes[point->owner].cmd.pipeline_negated;
  return shell_flow_returning_edge_status(point, edge) ==
         (normalized ? SHELL_STATUS_SUCCESS : SHELL_STATUS_FAILURE);
}

static SHELL_NONNULL(1, 2, 3) uint8_t
    flow_scalar_peer_value(const flow_job_state_t *state,
                           const shell_dep_scalar_comparison_t *peer,
                           const char *name, size_t width, uint16_t attributes,
                           uint8_t saved, const uint8_t *copy, uint8_t current,
                           bool equal) {
  const char *other;
  size_t length;
  if (width == peer->left_length && !memcmp(name, peer->left, width)) {
    other = peer->right;
    length = peer->right_length;
  } else if (width == peer->right_length && !memcmp(name, peer->right, width)) {
    other = peer->left;
    length = peer->left_length;
  } else
    return current;
  uint8_t token = flow_named_scalar_binding_token(state, other, length,
                                                  attributes, saved, copy);
  if (!equal) {
    if (flow_scalar_nullish_token(state->literal_catalog, token, true) &&
        !flow_scalar_nonempty_token(state->literal_catalog, current, true))
      return FLOW_SCALAR_SET_NONEMPTY_TOKEN;
    return current;
  }
  if (flow_scalar_nullish_token(state->literal_catalog, token, true)) {
    if (flow_scalar_nullish_token(state->literal_catalog, current, true))
      return current;
    return flow_scalar_set_token(current, true) ? FLOW_SCALAR_SET_EMPTY_TOKEN
                                                : FLOW_SCALAR_NULLISH_TOKEN;
  }
  if (flow_scalar_byte_count_token(token)) {
    size_t count;
    if (flow_scalar_token_byte_count(state->literal_catalog, current, true,
                                     &count) &&
        count == (size_t)(token - FLOW_SCALAR_BYTE_COUNT_BASE))
      return current; /* an already exact peer remains exact */
    return token;
  }
  if (token == FLOW_SCALAR_SET_NONEMPTY_TOKEN)
    return flow_scalar_nonempty_token(state->literal_catalog, current, true)
               ? current
               : FLOW_SCALAR_SET_NONEMPTY_TOKEN;
  const char *bytes;
  size_t count;
  if (!token || token == SHELL_FLOW_NO_OWNER ||
      !shell_flow_literal_scalar_catalog_bytes(state->literal_catalog,
                                               token - 1u, &bytes, &count) ||
      !count)
    return current;
  return token;
}

static SHELL_NONNULL(1, 2, 4) uint8_t flow_scalar_export_document(
    const shell_dep_graph_t *dep,
    const shell_flow_literal_scalar_catalog_t *catalog, uint8_t owner,
    const char *name, size_t length) {
  if (!catalog->export_head[owner])
    return SHELL_FLOW_NO_OWNER;
  const shell_dep_cmd_t *cmd = &dep->nodes[owner].cmd;
  uint16_t operation = shell_dep_env_operation(cmd->status_env);
  uint32_t operand =
      shell_dep_env_matching_operand(cmd, operation, name, length);
  if (operand == cmd->token_count || cmd->token_lens[operand] == length)
    return SHELL_FLOW_NO_OWNER;
  for (uint8_t link = catalog->export_head[owner]; link;
       link = catalog->export_next[link - 1u]) {
    uint8_t source = link - 1u;
    if (dep->nodes[source].doc.name == cmd->tokens[operand])
      return source;
  }
  return SHELL_FLOW_NO_OWNER;
}

bool shell_flow_literal_scalar_catalog_export_operand_bytes(
    const shell_dep_graph_t *dep,
    const shell_flow_literal_scalar_catalog_t *catalog, uint8_t owner,
    uint32_t operand, const char **bytes, size_t *length) {
  if (owner >= dep->node_count || dep->nodes[owner].type != SHELL_NODE_CMD ||
      !catalog->export_head[owner])
    return false;
  const shell_dep_cmd_t *cmd = &dep->nodes[owner].cmd;
  if (operand >= cmd->token_count)
    return false;
  for (uint8_t link = catalog->export_head[owner]; link;
       link = catalog->export_next[link - 1u]) {
    uint8_t id = link - 1u;
    const shell_dep_doc_t *doc = &dep->nodes[id].doc;
    if (doc->name == cmd->tokens[operand] &&
        flow_scalar_export_document(dep, catalog, owner, doc->name,
                                    doc->name_len) == id)
      return shell_flow_literal_scalar_catalog_bytes(catalog, id, bytes,
                                                     length);
  }
  return false;
}

static SHELL_NONNULL(1, 2, 4) void flow_scalar_export_literal(
    const shell_dep_graph_t *dep, const flow_job_state_t *state, uint8_t owner,
    const char *name, size_t length, bool attributes, uint8_t *saved) {
  uint8_t doc = flow_scalar_export_document(dep, state->literal_catalog, owner,
                                            name, length);
  const char *source;
  size_t width;
  if (doc == SHELL_FLOW_NO_OWNER ||
      shell_dep_job_copy_document(&dep->nodes[doc].doc, &source, &width) ||
      (state->protected_name &&
       flow_catalog_contributors(state->literal_catalog, doc)))
    return; /* Named data contributors were projected on the incoming success
               edge. */
  unsigned positional;
  bool positional_store = shell_word_positional_assignment_reference(
      dep->nodes[doc].doc.value, dep->nodes[doc].doc.value_len, &positional);
  *saved = attributes || state->protected_name ? SHELL_FLOW_NO_OWNER
           : (state->literal_catalog->materialized_slot[doc] ||
              flow_scalar_byte_count_token(state->literal_values[doc]) ||
              (positional_store &&
               (state->literal_values[doc] == FLOW_SCALAR_SET_OPAQUE_TOKEN ||
                state->literal_values[doc] == FLOW_SCALAR_SET_NONEMPTY_TOKEN)))
               ? state->literal_values[doc]
           : shell_word_passive_assignment_value(dep->nodes[doc].doc.value,
                                                 dep->nodes[doc].doc.value_len)
               ? (shell_word_assignment_has_literal_byte(
                      dep->nodes[doc].doc.value, dep->nodes[doc].doc.value_len)
                      ? FLOW_SCALAR_SET_NONEMPTY_TOKEN
                      : FLOW_SCALAR_SET_OPAQUE_TOKEN)
               : SHELL_FLOW_NO_OWNER;
}

/* Assignment words expand before the builtin applies any of its
 * selected writes. Resolve each requested destination against the same
 * incoming name lanes, not a partially updated list. */
static SHELL_NONNULL(1, 2, 4, 8, 9) bool flow_scalar_export_copy(
    const shell_dep_graph_t *dep, const flow_job_state_t *state, uint8_t owner,
    const char *name, size_t length, uint16_t attributes, uint8_t saved,
    const uint8_t *copy, uint8_t *value) {
  uint8_t doc = flow_scalar_export_document(dep, state->literal_catalog, owner,
                                            name, length);
  const char *source;
  size_t width;
  if (doc == SHELL_FLOW_NO_OWNER)
    return false;
  if (shell_dep_job_copy_document(&dep->nodes[doc].doc, &source, &width)) {
    *value = flow_named_scalar_transfer(state, source, width, attributes, saved,
                                        copy);
    if (!state->protected_name && *value == SHELL_FLOW_NO_OWNER &&
        state->literal_catalog->materialized_slot[doc])
      *value = state->literal_values[doc];
    if (!state->protected_name && *value == SHELL_FLOW_NO_OWNER)
      *value = FLOW_SCALAR_SET_OPAQUE_TOKEN;
    return true;
  }
  if (state->protected_name &&
      flow_catalog_contributors(state->literal_catalog, doc)) {
    *value = flow_composed_origin(dep, state, doc, attributes, saved, copy);
    return true;
  }
  return false;
}

/* A selected ordinary unset can remove a binding or leave it unchanged;
 * neither alternative can make an already nullish scalar nonempty.
 * Do not preserve exact emptiness or presence on the attempted lane. */
static SHELL_NONNULL(1, 2, 3, 4) uint8_t
    flow_scalar_invalidated_value(const shell_dep_graph_t *dep,
                                  const shell_flow_point_t *point,
                                  const flow_job_state_t *state,
                                  const char *name, size_t width, bool altered,
                                  uint8_t prior) {
  if (!altered && state->literal_catalog && !state->protected_name &&
      point->kind == SHELL_FLOW_INVOKE &&
      flow_scalar_nullish_token(state->literal_catalog, prior, true)) {
    const shell_dep_cmd_t *cmd = &dep->nodes[point->owner].cmd;
    if (shell_dep_env_operation(cmd->status_env) == SHELL_DEP_ENV_UNSET &&
        shell_dep_env_matching_operand(cmd, SHELL_DEP_ENV_UNSET, name, width) <
            cmd->token_count)
      return prior == FLOW_SCALAR_UNSET_TOKEN ? prior
                                              : FLOW_SCALAR_NULLISH_TOKEN;
  }
  return SHELL_FLOW_NO_OWNER;
}

static SHELL_NONNULL(1, 2, 4) void flow_last_job_step(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph, uint16_t at,
    flow_job_state_t *state, flow_scheduled_work_t *work) {
  uint8_t last = state->last[at];
  if (!last)
    return;
  const shell_flow_point_t *point = &graph->points[at];
  if (point->kind == SHELL_FLOW_ASYNC_LAUNCH &&
      !(dep->nodes[point->owner].cmd.group_kinds & SHELL_GROUP_SUBSHELL))
    last = (uint8_t)(point->owner + 1u);
  const shell_dep_printf_assignment_request_t *write =
      state->literal_writes && point->owner < dep->node_count
          ? &state->literal_writes[point->owner]
          : NULL;
  const shell_dep_printf_scalar_ref_t *source_write =
      state->literal_copies && point->owner < dep->node_count
          ? &state->literal_copies[point->owner]
          : NULL;
  bool copy_writer =
      (source_write && source_write->name) ||
      (write && write->name && state->protected_name &&
       state->literal_catalog &&
       flow_catalog_contributors(state->literal_catalog, point->owner));
  bool exact_writer = write && write->name && point->kind == SHELL_FLOW_INVOKE;
  bool exact_writer_setup =
      write && write->name && point->kind == SHELL_FLOW_FILE_SETUP;
  /* The selected finite local read's physical setup has the same
   * admission as a single exact writer. It cannot itself perform a
   * parent scalar store, including on the independent failed-open edge. */
  bool multi_read_setup =
      state->literal_catalog && point->kind == SHELL_FLOW_FILE_SETUP &&
      (shell_flow_owner_contains(&state->literal_catalog->multi_read_success,
                                 point->owner) ||
       shell_flow_owner_contains(
           &state->literal_catalog->multi_read_assigned_failures,
           point->owner));
  uint16_t attributes = state->attributes ? state->attributes[at] : 0u;
  if (state->attributes && !exact_writer && !exact_writer_setup &&
      !multi_read_setup) {
    if (flow_pristine_name_clobbered(dep, point, state->name, state->length))
      attributes |= 1u;
    for (unsigned j = 0; j < state->copy_count; ++j)
      if (flow_pristine_name_clobbered(dep, point, state->copy[j].name,
                                       state->copy[j].length))
        attributes |= (uint16_t)(2u << j);
  }
  uint8_t saved = state->saved ? state->saved[at] : 0u;
  uint8_t copy[FLOW_JOB_COPY_LANES] = {0};
  for (unsigned j = 0; j < state->copy_count; ++j)
    copy[j] = state->copy[j].input[at];
  uint8_t copied = SHELL_FLOW_NO_OWNER;
  uint8_t exported_copies[FLOW_JOB_COPY_LANES + 1u];
  uint16_t export_copy_mask = 0u;
  if (state->saved && state->literal_catalog &&
      point->kind == SHELL_FLOW_INVOKE &&
      state->literal_catalog->export_head[point->owner]) {
    if (flow_scalar_export_copy(dep, state, point->owner, state->name,
                                state->length, attributes, saved, copy,
                                &exported_copies[0]))
      export_copy_mask |= 1u;
    for (unsigned j = 0; j < state->copy_count; ++j)
      if (flow_scalar_export_copy(dep, state, point->owner, state->copy[j].name,
                                  state->copy[j].length, attributes, saved,
                                  copy, &exported_copies[j + 1u]))
        export_copy_mask |= (uint16_t)(2u << j);
  }
  if (exact_writer && copy_writer)
    copied = source_write && source_write->name
                 ? flow_named_scalar_transfer(state, source_write->name,
                                              source_write->length, attributes,
                                              saved, copy)
                 : flow_composed_origin(dep, state, point->owner, attributes,
                                        saved, copy);
  if (exact_writer && copy_writer && !state->protected_name &&
      copied == SHELL_FLOW_NO_OWNER && state->literal_catalog &&
      state->literal_catalog->materialized_slot[point->owner])
    copied = state->literal_values[point->owner];
  if (exact_writer && copy_writer && !state->protected_name &&
      state->literal_catalog && copied == SHELL_FLOW_NO_OWNER)
    copied = FLOW_SCALAR_SET_OPAQUE_TOKEN;
  bool getopts_writer =
      write && write->name && state->literal_catalog &&
      shell_dep_getopts_scalar_effect(&dep->nodes[point->owner].cmd,
                                      write->name, write->name_length) ==
          SHELL_DEP_GETOPTS_SCALAR_REPLACE;
  if (getopts_writer && exact_writer) {
    /* The ordinary target and implicit OPTARG are independent writes.
     * Even a failing parser attempt cannot borrow stale OPTARG or OPTIND
     * bytes. A temporary cursor cannot publish parent output. */
    if (state->saved && state->length == 6u &&
        (!memcmp(state->name, "OPTARG", 6u) ||
         !memcmp(state->name, "OPTIND", 6u)))
      saved = SHELL_FLOW_NO_OWNER;
    for (unsigned j = 0; j < state->copy_count; ++j)
      if (state->copy[j].length == 6u &&
          (!memcmp(state->copy[j].name, "OPTARG", 6u) ||
           !memcmp(state->copy[j].name, "OPTIND", 6u)))
        copy[j] = SHELL_FLOW_NO_OWNER;
  }
  bool assigned_read_failure =
      state->literal_catalog &&
      shell_flow_owner_contains(&state->literal_catalog->assigned_read_failures,
                                point->owner);
  bool result_failure =
      assigned_read_failure ||
      (state->literal_catalog &&
       shell_flow_owner_contains(
           &state->literal_catalog->getopts_terminal_failures, point->owner));
  if (exact_writer ||
      (write && write->name && !copy_writer &&
       point->kind == (result_failure ? SHELL_FLOW_RETURN_FAILURE
                                      : SHELL_FLOW_RETURN_SUCCESS))) {
    /* The invocation may replace the value even on failure. Only the
     * independent certified raw-return lane supplies rendered bytes,
     * including a finite frame whose failure necessarily assigned. */
    uint8_t value = exact_writer || state->protected_name
                        ? SHELL_FLOW_NO_OWNER
                        : state->literal_values[point->owner];
    if (!exact_writer && getopts_writer && !state->protected_name &&
        point->kind == SHELL_FLOW_RETURN_SUCCESS &&
        value == SHELL_FLOW_NO_OWNER)
      value = FLOW_SCALAR_SET_NONEMPTY_TOKEN;
    if (!exact_writer && state->literal_catalog && !state->protected_name &&
        value == SHELL_FLOW_NO_OWNER &&
        (point->kind == SHELL_FLOW_RETURN_SUCCESS || assigned_read_failure) &&
        (shell_flow_owner_contains(&state->literal_catalog->bound_printf,
                                   point->owner) ||
         dep->nodes[point->owner].cmd.read_plain_target_argument ||
         shell_dep_read_implicit_reply_effect(&dep->nodes[point->owner].cmd) ==
             SHELL_DEP_READ_SCALAR_REPLACE))
      value = FLOW_SCALAR_SET_OPAQUE_TOKEN;
    if (state->saved && state->length == write->name_length &&
        !memcmp(state->name, write->name, state->length))
      saved = attributes & 1u ? SHELL_FLOW_NO_OWNER : value;
    for (unsigned j = 0; j < state->copy_count; ++j)
      if (state->copy[j].length == write->name_length &&
          !memcmp(state->copy[j].name, write->name, write->name_length))
        copy[j] = attributes & (2u << j) ? SHELL_FLOW_NO_OWNER : value;
  }
  if (state->saved && getopts_writer && !state->protected_name &&
      point->kind == (result_failure ? SHELL_FLOW_RETURN_FAILURE
                                     : SHELL_FLOW_RETURN_SUCCESS)) {
    uint8_t index = state->literal_catalog->getopts_optind[point->owner];
    if (index) {
      if (!(attributes & 1u) && state->length == 6u &&
          !memcmp(state->name, "OPTIND", 6u))
        saved = index;
      for (unsigned j = 0; j < state->copy_count; ++j)
        if (!(attributes & (2u << j)) && state->copy[j].length == 6u &&
            !memcmp(state->copy[j].name, "OPTIND", 6u))
          copy[j] = index;
    }
    uint8_t argument = state->literal_catalog->getopts_optarg[point->owner];
    if (argument) {
      if (!(attributes & 1u) && state->length == 6u &&
          !memcmp(state->name, "OPTARG", 6u))
        saved = argument;
      for (unsigned j = 0; j < state->copy_count; ++j)
        if (!(attributes & (2u << j)) && state->copy[j].length == 6u &&
            !memcmp(state->copy[j].name, "OPTARG", 6u))
          copy[j] = argument;
    }
  }
  if (state->saved && state->literal_catalog &&
      point->kind == SHELL_FLOW_RETURN_SUCCESS &&
      state->literal_catalog->export_head[point->owner]) {
    /* Earlier operands may have succeeded on a failing list. Only the
     * independent successful return establishes each selected final
     * literal assignment, including remove-export assignments. */
    flow_scalar_export_literal(dep, state, point->owner, state->name,
                               state->length, (attributes & 1u) != 0, &saved);
    for (unsigned j = 0; j < state->copy_count; ++j)
      flow_scalar_export_literal(dep, state, point->owner, state->copy[j].name,
                                 state->copy[j].length,
                                 (attributes & (2u << j)) != 0, &copy[j]);
  }
  bool literal_store =
      state->literal_values && point->kind == SHELL_FLOW_ENTRY_SCALAR_STORE;
  bool captured_store = state->literal_values &&
                        point->kind == SHELL_FLOW_CAPTURE_SUCCESS &&
                        graph->capture_producer[point->owner];
  if (state->saved && (point->kind == SHELL_FLOW_JOB_CAPTURE || literal_store ||
                       captured_store)) {
    uint8_t target = literal_store    ? point->entry_scalar_document
                     : captured_store ? point->capture_document
                                      : point->job_capture_document;
    const shell_dep_doc_t *doc = &dep->nodes[target].doc;
    uint8_t transferred = SHELL_FLOW_NO_OWNER;
    const char *source;
    size_t length;
    if (state->protected_name) {
      if (!captured_store && shell_dep_job_copy_document(doc, &source, &length))
        transferred = flow_named_scalar_transfer(state, source, length,
                                                 attributes, saved, copy);
      else if (!captured_store)
        transferred =
            flow_composed_origin(dep, state, target, attributes, saved, copy);
    } else if (captured_store) {
      transferred =
          state->literal_values[graph->capture_producer[point->owner] - 1u];
      if (state->literal_catalog && transferred == SHELL_FLOW_NO_OWNER)
        transferred = FLOW_SCALAR_SET_OPAQUE_TOKEN;
    } else if (literal_store) {
      uint8_t alias = graph->entry_scalar_alias_value[point->owner];
      transferred = state->literal_values[alias ? alias - 1u : target];
    } else if (shell_dep_job_capture_document(doc)) {
      if (!state->literal_values)
        transferred = last;
    } else if (shell_dep_job_copy_document(doc, &source, &length)) {
      transferred = flow_named_scalar_transfer(state, source, length,
                                               attributes, saved, copy);
      if (transferred == SHELL_FLOW_NO_OWNER && state->literal_catalog &&
          state->literal_values &&
          state->literal_catalog->materialized_slot[target])
        transferred = state->literal_values[target];
    } else if (state->literal_values) {
      transferred = state->literal_values[target];
    }
    if (state->literal_catalog && !state->protected_name && !captured_store &&
        (transferred == SHELL_FLOW_NO_OWNER ||
         (transferred && transferred <= dep->node_count &&
          !state->literal_catalog->materialized_slot[transferred - 1u])) &&
        (literal_store || shell_dep_job_copy_document(doc, &source, &length) ||
         (doc->value &&
          shell_word_passive_assignment_value(doc->value, doc->value_len))))
      transferred = doc->value && shell_word_assignment_has_literal_byte(
                                      doc->value, doc->value_len)
                        ? FLOW_SCALAR_SET_NONEMPTY_TOKEN
                        : FLOW_SCALAR_SET_OPAQUE_TOKEN;
    /* Read the old value before writing either destination. This also
     * preserves identity copies without treating an absent source as a PID. */
    if (shell_dep_doc_env_name_equals(doc, state->name, state->length))
      saved = (attributes & 1u) ? SHELL_FLOW_NO_OWNER : transferred;
    for (unsigned j = 0; j < state->copy_count; ++j)
      if (shell_dep_doc_env_name_equals(doc, state->copy[j].name,
                                        state->copy[j].length))
        copy[j] = (attributes & (2u << j)) ? SHELL_FLOW_NO_OWNER : transferred;
  } else if (!exact_writer && !exact_writer_setup && !multi_read_setup) {
    bool opaque_scope =
        state->literal_values && flow_literal_scalar_scope_barrier(dep, point);
    if (state->saved &&
        (opaque_scope ||
         (state->literal_values ? flow_capture_value_clobbered(
                                      dep, point, state->name, state->length)
                                : flow_job_clobbers_scalar(
                                      dep, point, state->name, state->length))))
      saved = flow_scalar_invalidated_value(
          dep, point, state, state->name, state->length,
          opaque_scope || (attributes & 1u), saved);
    for (unsigned j = 0; j < state->copy_count; ++j)
      if (opaque_scope ||
          (state->literal_values
               ? flow_capture_value_clobbered(dep, point, state->copy[j].name,
                                              state->copy[j].length)
               : flow_job_clobbers_scalar(dep, point, state->copy[j].name,
                                          state->copy[j].length)))
        copy[j] = flow_scalar_invalidated_value(
            dep, point, state, state->copy[j].name, state->copy[j].length,
            opaque_scope || (attributes & (2u << j)), copy[j]);
  }
  if (state->saved && state->literal_catalog && !state->protected_name &&
      point->kind == SHELL_FLOW_INVOKE &&
      (shell_flow_owner_contains(&state->literal_catalog->multi_read_success,
                                 point->owner) ||
       shell_flow_owner_contains(
           &state->literal_catalog->multi_read_assigned_failures,
           point->owner))) {
    const shell_dep_cmd_t *cmd = &dep->nodes[point->owner].cmd;
    shell_dep_read_scalar_effect_t effect =
        shell_dep_read_scalar_effect(cmd, state->name, state->length);
    if (effect == SHELL_DEP_READ_SCALAR_REPLACE ||
        effect == SHELL_DEP_READ_SCALAR_EMPTY)
      saved = SHELL_FLOW_NO_OWNER;
    for (unsigned j = 0; j < state->copy_count; ++j) {
      effect = shell_dep_read_scalar_effect(cmd, state->copy[j].name,
                                            state->copy[j].length);
      if (effect == SHELL_DEP_READ_SCALAR_REPLACE ||
          effect == SHELL_DEP_READ_SCALAR_EMPTY)
        copy[j] = SHELL_FLOW_NO_OWNER;
    }
  }
  if (state->saved && state->literal_catalog && !state->protected_name &&
      ((point->kind == SHELL_FLOW_RETURN_SUCCESS &&
        shell_flow_owner_contains(&state->literal_catalog->multi_read_success,
                                  point->owner)) ||
       (point->kind == SHELL_FLOW_RETURN_FAILURE &&
        shell_flow_owner_contains(
            &state->literal_catalog->multi_read_assigned_failures,
            point->owner)))) {
    const shell_dep_cmd_t *cmd = &dep->nodes[point->owner].cmd;
    bool rendered =
        write && write->name &&
        state->literal_values[point->owner] != SHELL_FLOW_NO_OWNER &&
        point->kind == (assigned_read_failure ? SHELL_FLOW_RETURN_FAILURE
                                              : SHELL_FLOW_RETURN_SUCCESS);
    bool unsplit = shell_flow_owner_contains(
        &state->literal_catalog->multi_read_unsplit, point->owner);
    shell_dep_read_scalar_effect_t effect =
        shell_dep_read_scalar_effect(cmd, state->name, state->length);
    if (!(attributes & 1u)) {
      if (effect == SHELL_DEP_READ_SCALAR_REPLACE &&
          !(rendered && state->length == write->name_length &&
            !memcmp(state->name, write->name, state->length))) {
        uint8_t fact =
            flow_read_target_fact(state->literal_catalog, cmd, point->owner,
                                  state->name, state->length);
        saved = fact != SHELL_FLOW_NO_OWNER ? fact
                : unsplit && shell_dep_read_later_target(cmd, state->name,
                                                         state->length)
                    ? FLOW_SCALAR_SET_EMPTY_TOKEN
                    : FLOW_SCALAR_SET_OPAQUE_TOKEN;
      } else if (effect == SHELL_DEP_READ_SCALAR_EMPTY)
        saved = FLOW_SCALAR_SET_EMPTY_TOKEN;
    }
    for (unsigned j = 0; j < state->copy_count; ++j) {
      effect = shell_dep_read_scalar_effect(cmd, state->copy[j].name,
                                            state->copy[j].length);
      if (!(attributes & (2u << j))) {
        if (effect == SHELL_DEP_READ_SCALAR_REPLACE &&
            !(rendered && state->copy[j].length == write->name_length &&
              !memcmp(state->copy[j].name, write->name,
                      state->copy[j].length))) {
          uint8_t fact =
              flow_read_target_fact(state->literal_catalog, cmd, point->owner,
                                    state->copy[j].name, state->copy[j].length);
          copy[j] =
              fact != SHELL_FLOW_NO_OWNER ? fact
              : unsplit && shell_dep_read_later_target(cmd, state->copy[j].name,
                                                       state->copy[j].length)
                  ? FLOW_SCALAR_SET_EMPTY_TOKEN
                  : FLOW_SCALAR_SET_OPAQUE_TOKEN;
        } else if (effect == SHELL_DEP_READ_SCALAR_EMPTY)
          copy[j] = FLOW_SCALAR_SET_EMPTY_TOKEN;
      }
    }
  }
  /* A successful ordinary unset removes the selected binding. Preserve
   * the separate unknown state on failed/unassignable or opaque routes.
   * Converted or redirected names require another proof. */
  if (state->saved && state->literal_catalog && !state->protected_name &&
      point->kind == SHELL_FLOW_RETURN_SUCCESS) {
    const shell_dep_cmd_t *cmd = &dep->nodes[point->owner].cmd;
    uint16_t operation = shell_dep_env_operation(cmd->status_env);
    if (operation == SHELL_DEP_ENV_UNSET) {
      if (!(attributes & 1u) &&
          shell_dep_env_matching_operand(cmd, operation, state->name,
                                         state->length) < cmd->token_count)
        saved = FLOW_SCALAR_UNSET_TOKEN;
      for (unsigned j = 0; j < state->copy_count; ++j)
        if (!(attributes & (2u << j)) &&
            shell_dep_env_matching_operand(cmd, operation, state->copy[j].name,
                                           state->copy[j].length) <
                cmd->token_count)
          copy[j] = FLOW_SCALAR_UNSET_TOKEN;
    }
  }
  if (state->result_seed.name && at == state->result_point) {
    const shell_dep_wait_scalar_t *seed = &state->result_seed;
    if (state->saved && state->length == seed->length &&
        !memcmp(state->name, seed->name, seed->length))
      saved =
          attributes & 1u ? SHELL_FLOW_NO_OWNER : FLOW_JOB_WAIT_RESULT_TOKEN;
    for (unsigned j = 0; j < state->copy_count; ++j)
      if (state->copy[j].length == seed->length &&
          !memcmp(state->copy[j].name, seed->name, seed->length))
        copy[j] = attributes & (2u << j) ? SHELL_FLOW_NO_OWNER
                                         : FLOW_JOB_WAIT_RESULT_TOKEN;
  }
  const shell_dep_scalar_equality_witness_t *equality =
      state->literal_equalities && point->owner < dep->node_count
          ? &state->literal_equalities[point->owner]
          : NULL;
  const shell_dep_scalar_comparison_t *peer =
      state->literal_catalog && !state->protected_name &&
              point->owner < dep->node_count
          ? &state->literal_catalog->peer_equalities[point->owner]
          : NULL;
  shell_dep_scalar_string_test_t presence;
  bool presence_test =
      state->literal_catalog && !state->protected_name &&
      (point->kind == SHELL_FLOW_PREDICATE ||
       point->kind == SHELL_FLOW_RETURN_SUCCESS ||
       point->kind == SHELL_FLOW_RETURN_FAILURE) &&
      shell_dep_flow_passive_scalar_predicate(&dep->nodes[point->owner].cmd) &&
      shell_dep_scalar_string_test(&dep->nodes[point->owner].cmd, &presence) &&
      (presence.empty_return == SHELL_DEP_RETURN_SUCCESS ||
       presence.empty_return == SHELL_DEP_RETURN_FAILURE);
  if (presence_test &&
      dep->nodes[point->owner].cmd.kind == SHELL_COMMAND_CONDITIONAL &&
      dep->nodes[point->owner].cmd.conditional_negated)
    presence.empty_return = presence.empty_return == SHELL_DEP_RETURN_SUCCESS
                                ? SHELL_DEP_RETURN_FAILURE
                                : SHELL_DEP_RETURN_SUCCESS;
  const char *presence_name;
  size_t presence_width;
  bool set_on_success;
  bool binding_test = state->literal_catalog && !state->protected_name &&
                      (point->kind == SHELL_FLOW_PREDICATE ||
                       point->kind == SHELL_FLOW_RETURN_SUCCESS ||
                       point->kind == SHELL_FLOW_RETURN_FAILURE) &&
                      shell_dep_scalar_presence_test(
                          &dep->nodes[point->owner].cmd, &presence_name,
                          &presence_width, &set_on_success);
  shell_dep_scalar_length_test_t measured;
  bool count_test =
      state->literal_catalog && !state->protected_name &&
      dep->entry_character_mode == SHELL_DEP_ENTRY_CHARACTERS_C_POSIX &&
      (point->kind == SHELL_FLOW_PREDICATE ||
       point->kind == SHELL_FLOW_RETURN_SUCCESS ||
       point->kind == SHELL_FLOW_RETURN_FAILURE) &&
      shell_dep_scalar_length_test(&dep->nodes[point->owner].cmd, &measured) &&
      measured.limit > 0u && measured.limit <= FLOW_SCALAR_BYTE_COUNT_MAX &&
      (measured.predicate == SHELL_CONDITIONAL_NUMERIC_EQUAL ||
       measured.predicate == SHELL_CONDITIONAL_NUMERIC_NOT_EQUAL);
  shell_dep_scalar_length_test_t zero_length;
  uint8_t empty_return = SHELL_STATUS_EITHER,
          empty_outcome = SHELL_STATUS_EITHER;
  if (state->literal_catalog && !state->protected_name &&
      (point->kind == SHELL_FLOW_PREDICATE ||
       point->kind == SHELL_FLOW_RETURN_SUCCESS ||
       point->kind == SHELL_FLOW_RETURN_FAILURE) &&
      shell_dep_scalar_length_test(&dep->nodes[point->owner].cmd,
                                   &zero_length)) {
    shell_dep_scalar_length_outcomes_t outcomes;
    if (shell_dep_scalar_length_outcomes(&zero_length, "", 0u, &outcomes) &&
        outcomes.c_posix == outcomes.utf8)
      empty_outcome = outcomes.c_posix;
    empty_return = shell_dep_scalar_length_empty_return(&zero_length);
    if (zero_length.negated)
      empty_return = shell_status_invert(empty_return);
  }
  shell_flow_adjacency_t next = shell_flow_outgoing(graph, at);
  for (uint16_t e = 0; e < next.count; ++e) {
    uint16_t to = next.points[e];
    bool equality_edge = equality && equality->name &&
                         flow_scalar_equality_edge(dep, point, (uint8_t)e,
                                                   equality->equal_on_success);
    bool peer_edge =
        peer && peer->left &&
        flow_scalar_equality_edge(dep, point, (uint8_t)e, !peer->unequal);
    bool peer_unequal_edge =
        peer && peer->left &&
        flow_scalar_equality_edge(dep, point, (uint8_t)e, peer->unequal);
    bool nonempty_edge =
        presence_test && flow_scalar_equality_edge(
                             dep, point, (uint8_t)e,
                             presence.empty_return == SHELL_DEP_RETURN_FAILURE);
    bool nullish_edge = presence_test &&
                        flow_scalar_equality_edge(dep, point, (uint8_t)e,
                                                  presence.empty_return ==
                                                      SHELL_DEP_RETURN_SUCCESS);
    bool set_edge = binding_test && flow_scalar_equality_edge(
                                        dep, point, (uint8_t)e, set_on_success);
    bool unset_edge =
        binding_test &&
        flow_scalar_equality_edge(dep, point, (uint8_t)e, !set_on_success);
    bool count_edge =
        count_test &&
        flow_scalar_equality_edge(
            dep, point, (uint8_t)e,
            (measured.predicate == SHELL_CONDITIONAL_NUMERIC_EQUAL) !=
                measured.negated);
    bool zero_edge =
        (empty_return == SHELL_STATUS_SUCCESS ||
         empty_return == SHELL_STATUS_FAILURE) &&
        flow_scalar_equality_edge(dep, point, (uint8_t)e,
                                  empty_return == SHELL_STATUS_SUCCESS);
    bool length_nonempty_edge =
        (empty_outcome == SHELL_STATUS_SUCCESS ||
         empty_outcome == SHELL_STATUS_FAILURE) &&
        flow_scalar_equality_edge(dep, point, (uint8_t)e,
                                  empty_outcome == SHELL_STATUS_FAILURE);
    uint8_t old = state->last[to];
    uint8_t joined = flow_job_join(old, last);
    bool changed = old != joined;
    state->last[to] = joined;
    bool success_copy = exact_writer && copy_writer &&
                        graph->points[to].kind == SHELL_FLOW_RETURN_SUCCESS &&
                        graph->points[to].owner == point->owner;
    bool success_export_copy =
        export_copy_mask &&
        graph->points[to].kind == SHELL_FLOW_RETURN_SUCCESS &&
        graph->points[to].owner == point->owner;
    if (state->saved) {
      old = state->saved[to];
      uint8_t value = saved;
      if (success_copy && !(attributes & 1u) &&
          state->length == write->name_length &&
          !memcmp(state->name, write->name, state->length))
        value = copied;
      if (success_export_copy && (export_copy_mask & 1u) && !(attributes & 1u))
        value = exported_copies[0];
      if (equality_edge && !(attributes & 1u) &&
          state->length == equality->name_length &&
          !memcmp(state->name, equality->name, state->length))
        value = state->literal_values[point->owner];
      if ((peer_edge || peer_unequal_edge) && !(attributes & 1u))
        value =
            flow_scalar_peer_value(state, peer, state->name, state->length,
                                   attributes, saved, copy, value, peer_edge);
      if (nonempty_edge && !(attributes & 1u) &&
          state->length == presence.name_length &&
          !memcmp(state->name, presence.name, state->length) &&
          !flow_scalar_nonempty_token(state->literal_catalog, value, true))
        value = FLOW_SCALAR_SET_NONEMPTY_TOKEN;
      if (nullish_edge && !(attributes & 1u) &&
          state->length == presence.name_length &&
          !memcmp(state->name, presence.name, state->length) &&
          !flow_scalar_nullish_token(state->literal_catalog, value, true))
        value = flow_scalar_set_token(value, true) ? FLOW_SCALAR_SET_EMPTY_TOKEN
                                                   : FLOW_SCALAR_NULLISH_TOKEN;
      if ((set_edge || unset_edge) && !(attributes & 1u) &&
          state->length == presence_width &&
          !memcmp(state->name, presence_name, state->length)) {
        if (unset_edge)
          value = FLOW_SCALAR_UNSET_TOKEN;
        else if (value == FLOW_SCALAR_NULLISH_TOKEN)
          value = FLOW_SCALAR_SET_EMPTY_TOKEN;
        else if (!flow_scalar_set_token(value, true))
          value = FLOW_SCALAR_SET_OPAQUE_TOKEN;
      }
      if (count_edge && !(attributes & 1u) &&
          state->length == measured.name_length &&
          !memcmp(state->name, measured.name, state->length)) {
        size_t count;
        if (!flow_scalar_token_byte_count(state->literal_catalog, value, true,
                                          &count) ||
            count != measured.limit)
          value = (uint8_t)(FLOW_SCALAR_BYTE_COUNT_BASE + measured.limit);
      }
      if (zero_edge && !(attributes & 1u) &&
          state->length == zero_length.name_length &&
          !memcmp(state->name, zero_length.name, state->length) &&
          !flow_scalar_nullish_token(state->literal_catalog, value, true))
        value = flow_scalar_set_token(value, true) ? FLOW_SCALAR_SET_EMPTY_TOKEN
                                                   : FLOW_SCALAR_NULLISH_TOKEN;
      if (length_nonempty_edge && !(attributes & 1u) &&
          state->length == zero_length.name_length &&
          !memcmp(state->name, zero_length.name, state->length) &&
          !flow_scalar_nonempty_token(state->literal_catalog, value, true))
        value = FLOW_SCALAR_SET_NONEMPTY_TOKEN;
      joined = state->literal_catalog && !state->protected_name
                   ? flow_scalar_join(state->literal_catalog, old, value, true)
                   : flow_job_join(old, value);
      changed |= old != joined;
      state->saved[to] = joined;
    }
    for (unsigned j = 0; j < state->copy_count; ++j) {
      old = state->copy[j].input[to];
      uint8_t value = copy[j];
      if (success_copy && !(attributes & (2u << j)) &&
          state->copy[j].length == write->name_length &&
          !memcmp(state->copy[j].name, write->name, write->name_length))
        value = copied;
      if (success_export_copy && (export_copy_mask & (2u << j)) &&
          !(attributes & (2u << j)))
        value = exported_copies[j + 1u];
      if (equality_edge && !(attributes & (2u << j)) &&
          state->copy[j].length == equality->name_length &&
          !memcmp(state->copy[j].name, equality->name, state->copy[j].length))
        value = state->literal_values[point->owner];
      if ((peer_edge || peer_unequal_edge) && !(attributes & (2u << j)))
        value = flow_scalar_peer_value(state, peer, state->copy[j].name,
                                       state->copy[j].length, attributes, saved,
                                       copy, value, peer_edge);
      if (nonempty_edge && !(attributes & (2u << j)) &&
          state->copy[j].length == presence.name_length &&
          !memcmp(state->copy[j].name, presence.name, state->copy[j].length) &&
          !flow_scalar_nonempty_token(state->literal_catalog, value, true))
        value = FLOW_SCALAR_SET_NONEMPTY_TOKEN;
      if (nullish_edge && !(attributes & (2u << j)) &&
          state->copy[j].length == presence.name_length &&
          !memcmp(state->copy[j].name, presence.name, state->copy[j].length) &&
          !flow_scalar_nullish_token(state->literal_catalog, value, true))
        value = flow_scalar_set_token(value, true) ? FLOW_SCALAR_SET_EMPTY_TOKEN
                                                   : FLOW_SCALAR_NULLISH_TOKEN;
      if ((set_edge || unset_edge) && !(attributes & (2u << j)) &&
          state->copy[j].length == presence_width &&
          !memcmp(state->copy[j].name, presence_name, state->copy[j].length)) {
        if (unset_edge)
          value = FLOW_SCALAR_UNSET_TOKEN;
        else if (value == FLOW_SCALAR_NULLISH_TOKEN)
          value = FLOW_SCALAR_SET_EMPTY_TOKEN;
        else if (!flow_scalar_set_token(value, true))
          value = FLOW_SCALAR_SET_OPAQUE_TOKEN;
      }
      if (count_edge && !(attributes & (2u << j)) &&
          state->copy[j].length == measured.name_length &&
          !memcmp(state->copy[j].name, measured.name, state->copy[j].length)) {
        size_t count;
        if (!flow_scalar_token_byte_count(state->literal_catalog, value, true,
                                          &count) ||
            count != measured.limit)
          value = (uint8_t)(FLOW_SCALAR_BYTE_COUNT_BASE + measured.limit);
      }
      if (zero_edge && !(attributes & (2u << j)) &&
          state->copy[j].length == zero_length.name_length &&
          !memcmp(state->copy[j].name, zero_length.name,
                  state->copy[j].length) &&
          !flow_scalar_nullish_token(state->literal_catalog, value, true))
        value = flow_scalar_set_token(value, true) ? FLOW_SCALAR_SET_EMPTY_TOKEN
                                                   : FLOW_SCALAR_NULLISH_TOKEN;
      if (length_nonempty_edge && !(attributes & (2u << j)) &&
          state->copy[j].length == zero_length.name_length &&
          !memcmp(state->copy[j].name, zero_length.name,
                  state->copy[j].length) &&
          !flow_scalar_nonempty_token(state->literal_catalog, value, true))
        value = FLOW_SCALAR_SET_NONEMPTY_TOKEN;
      joined = state->literal_catalog && !state->protected_name
                   ? flow_scalar_join(state->literal_catalog, old, value, true)
                   : flow_job_join(old, value);
      changed |= old != joined;
      state->copy[j].input[to] = joined;
    }
    if (state->attributes) {
      uint16_t before = state->attributes[to];
      state->attributes[to] |= attributes;
      changed |= state->attributes[to] != before;
    }
    if (changed && work)
      flow_scheduled_queue(work, to);
  }
}

static SHELL_NONNULL(1, 3) bool flow_wait_job_selected(
    const shell_dep_cmd_t *cmd, const char *name,
    const flow_job_state_t *state) {
  if (!name)
    return shell_dep_wait_last_job_request(cmd);
  const char *candidate;
  size_t size;
  return shell_dep_wait_named_job_request(cmd, &candidate, &size) &&
         size == state->length && !memcmp(name, candidate, size);
}

/* Both saved-handle consumers and next-job requests use the same parent
 * capture transfer. No candidate indexes are retained per program point. */
static SHELL_NONNULL(1, 2, 4) void flow_job_propagate(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_schedule_t *schedule, flow_job_state_t *state) {
  state->last[SHELL_FLOW_ENTRY_ID] = SHELL_FLOW_NO_OWNER;
  if (state->saved)
    state->saved[SHELL_FLOW_ENTRY_ID] = SHELL_FLOW_NO_OWNER;
  for (unsigned j = 0; j < state->copy_count; ++j)
    state->copy[j].input[SHELL_FLOW_ENTRY_ID] = SHELL_FLOW_NO_OWNER;
  if (schedule && schedule->acyclic) {
    const shell_flow_order_t *order = &schedule->order;
    for (uint16_t i = 0; i < order->count; ++i)
      flow_last_job_step(dep, graph, order->points[i], state, NULL);
  } else {
    flow_scheduled_work_t work;
    flow_scheduled_work_start(&work, graph->point_count, SHELL_FLOW_ENTRY_ID,
                              schedule ? &schedule->components : NULL);
    for (uint16_t at; (at = flow_scheduled_next(&work)) != SHELL_FLOW_NO_POINT;)
      flow_last_job_step(dep, graph, at, state, &work);
  }
}

/* Share the complete parent invocation admission for value and owner
 * projections. An opaque callback could launch an unrepresented child
 * between later points; a subsequent launch alone cannot restore coverage. */
static SHELL_NONNULL(1, 2, 3) bool flow_job_parent_covered(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands) {
  if (!commands->async_launch_count)
    return false;
  for (uint16_t i = 0; i < commands->invocation_count; ++i)
    if (!shell_dep_job_analysis_preserves_parent(
            &dep->nodes[graph->points[commands->invocation[i]].owner].cmd))
      return false;
  return true;
}

static SHELL_NONNULL(1, 2, 3, 5, 6) void flow_job_wait_index(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, flow_job_state_t *state,
    shell_flow_last_job_wait_index_t *out) {
  memset(out->owner, SHELL_FLOW_NO_OWNER, sizeof out->owner);
  out->saved_is_latest = (shell_flow_owner_set_t){0};
  if (!flow_job_parent_covered(dep, graph, commands))
    return;
  shell_flow_owner_set_t selected = {0};
  bool requested = false;
  for (uint16_t i = 0; i < commands->invocation_count; ++i) {
    uint8_t owner = graph->points[commands->invocation[i]].owner;
    const shell_dep_cmd_t *cmd = &dep->nodes[owner].cmd;
    if (flow_wait_job_selected(cmd, state->name, state)) {
      shell_flow_owner_insert(&selected, owner);
      requested = true;
    }
  }
  if (!requested)
    return;
  flow_job_propagate(dep, graph, schedule, state);
  const uint8_t *incoming = state->saved ? state->saved : state->last;
  for (uint16_t i = 0; i < commands->invocation_count; ++i) {
    uint16_t at = commands->invocation[i];
    uint8_t owner = graph->points[at].owner;
    if (incoming[at] && incoming[at] != SHELL_FLOW_NO_OWNER &&
        shell_flow_owner_contains(&selected, owner)) {
      out->owner[owner] = (uint8_t)(incoming[at] - 1u);
      if (state->saved && schedule && schedule->acyclic &&
          incoming[at] == state->last[at])
        shell_flow_owner_insert(&out->saved_is_latest, owner);
    }
  }
}

void shell_flow_last_job_wait_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule,
    shell_flow_last_job_wait_index_t *out) {
  flow_job_state_t state = {0};
  flow_job_wait_index(dep, graph, commands, schedule, &state, out);
}

/* Walk explicitly named copy operands outwards from the selected cell.
 * Retain a bounded transitive name closure. Overflow stays unknown;
 * untracked names do not borrow a represented name.
 * The allocation is linear in points times the discovered name count.
 * A direct capture without copies needs no extra allocation.
 * The flow transfer, not discovery order, decides whether a source
 * was initialized before the destination read it. */
static SHELL_NONNULL(1, 2) void flow_add_copy_lane(flow_job_state_t *state,
                                                   const char *name,
                                                   size_t length,
                                                   unsigned budget) {
  if (length == state->length && !memcmp(state->name, name, length))
    return;
  unsigned lane = 0u;
  while (lane < state->copy_count &&
         (state->copy[lane].length != length ||
          memcmp(state->copy[lane].name, name, length)))
    ++lane;
  if (lane == state->copy_count && lane < budget) {
    state->copy[lane] = (flow_job_copy_lane_t){NULL, name, length};
    ++state->copy_count;
  }
}

static SHELL_NONNULL(1, 2) void flow_add_document_copy_lanes(
    const shell_dep_graph_t *dep, flow_job_state_t *state, uint8_t document,
    unsigned budget) {
  const flow_catalog_contributor_set_t *set =
      state->protected_name && state->literal_catalog
          ? flow_catalog_contributors(state->literal_catalog, document)
          : NULL;
  if (!set)
    return;
  for (uint8_t j = 0; j < set->refs.count; ++j)
    flow_add_copy_lane(state, flow_contributor_name(dep, document, set, j),
                       set->refs.spans[j].length, budget);
}

static SHELL_NONNULL(1, 2, 3) uint8_t *flow_prepare_job_copies(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    flow_job_state_t *state) {
  unsigned budget = 0u;
  for (uint16_t n = graph->point_count; n; n >>= 1u)
    ++budget;
  for (unsigned current = 0; current <= state->copy_count; ++current) {
    const char *name = current ? state->copy[current - 1u].name : state->name;
    size_t length = current ? state->copy[current - 1u].length : state->length;
    for (uint16_t at = 0; at < graph->point_count; ++at) {
      const shell_flow_point_t *point = &graph->points[at];
      const char *source;
      size_t width;
      if ((point->kind == SHELL_FLOW_JOB_CAPTURE ||
           (state->protected_name &&
            point->kind == SHELL_FLOW_ENTRY_SCALAR_STORE)) &&
          flow_job_capture_matches(dep, point, name, length)) {
        uint8_t document = point->kind == SHELL_FLOW_ENTRY_SCALAR_STORE
                               ? point->entry_scalar_document
                               : point->job_capture_document;
        if (!shell_dep_job_copy_document(&dep->nodes[document].doc, &source,
                                         &width)) {
          flow_add_document_copy_lanes(dep, state, document, budget);
          continue;
        }
      } else if (point->kind == SHELL_FLOW_RETURN_SUCCESS &&
                 state->literal_catalog &&
                 state->literal_catalog->export_head[point->owner]) {
        uint8_t doc = flow_scalar_export_document(dep, state->literal_catalog,
                                                  point->owner, name, length);
        if (doc == SHELL_FLOW_NO_OWNER)
          continue;
        if (!shell_dep_job_copy_document(&dep->nodes[doc].doc, &source,
                                         &width)) {
          flow_add_document_copy_lanes(dep, state, doc, budget);
          continue;
        }
      } else if (point->kind == SHELL_FLOW_RETURN_SUCCESS &&
                 state->literal_copies && state->literal_writes &&
                 state->literal_writes[point->owner].name) {
        const shell_dep_printf_assignment_request_t *target =
            &state->literal_writes[point->owner];
        if (target->name_length != length || memcmp(target->name, name, length))
          continue;
        source = state->literal_copies[point->owner].name;
        width = state->literal_copies[point->owner].length;
        if (!source) {
          flow_add_document_copy_lanes(dep, state, point->owner, budget);
          continue;
        }
      } else if (state->literal_catalog && !state->protected_name &&
                 point->owner < dep->node_count &&
                 (point->kind == SHELL_FLOW_PREDICATE ||
                  point->kind == SHELL_FLOW_RETURN_SUCCESS ||
                  point->kind == SHELL_FLOW_RETURN_FAILURE)) {
        const shell_dep_scalar_comparison_t *pair =
            &state->literal_catalog->peer_equalities[point->owner];
        if (pair->left && pair->left_length == length &&
            !memcmp(pair->left, name, length)) {
          source = pair->right;
          width = pair->right_length;
        } else if (pair->right && pair->right_length == length &&
                   !memcmp(pair->right, name, length)) {
          source = pair->left;
          width = pair->left_length;
        } else
          continue;
      } else {
        continue;
      }
      flow_add_copy_lane(state, source, width, budget);
    }
    if (state->copy_count == budget)
      break; /* Untracked copies stay unknown at their individual store. */
  }
  if (!state->copy_count)
    return NULL;
  uint8_t *histories = calloc(state->copy_count, graph->point_count);
  if (!histories) {
    state->copy_count = 0u; /* Direct captures can still be established. */
    return NULL;
  }
  for (unsigned j = 0; j < state->copy_count; ++j)
    state->copy[j].input = histories + (size_t)j * graph->point_count;
  return histories;
}

typedef struct {
  const shell_dep_graph_t *dep;
  const shell_flow_graph_t *flow;
  const shell_flow_schedule_t *schedule;
  const shell_flow_literal_scalar_catalog_t *catalog;
  uint16_t at;
  unsigned *budget;
  uint32_t *remaining;
  bool *limited;
  /* Repeated references in one RHS use the already selected token. */
  shell_dep_printf_scalar_ref_t name[SHELL_WORD_REFERENCE_SLOTS];
  uint8_t token[SHELL_WORD_REFERENCE_SLOTS];
  uint8_t count;
} flow_catalog_lookup_t;

static SHELL_NONNULL(2, 3) bool flow_catalog_charge(uint32_t charge,
                                                    uint32_t *remaining,
                                                    bool *limited) {
  if (charge > *remaining) {
    *limited = true;
    return false;
  }
  *remaining -= charge;
  return true;
}

static SHELL_NONNULL(1, 3, 4) shell_word_scalar_binding_t
    flow_catalog_token_binding(
        const shell_flow_literal_scalar_catalog_t *catalog, uint8_t token,
        const char **bytes, size_t *length) {
  if (flow_scalar_byte_count_token(token)) {
    *bytes = NULL;
    *length = token - FLOW_SCALAR_BYTE_COUNT_BASE;
    return SHELL_WORD_SCALAR_SET_BYTE_COUNT;
  }
  if (token == FLOW_SCALAR_SET_EMPTY_TOKEN) {
    *bytes = "";
    *length = 0u;
    return SHELL_WORD_SCALAR_SET;
  }
  if (token == FLOW_SCALAR_UNSET_TOKEN)
    return SHELL_WORD_SCALAR_UNSET;
  if (token == FLOW_SCALAR_NULLISH_TOKEN)
    return SHELL_WORD_SCALAR_EMPTY_OR_UNSET;
  if (token == FLOW_SCALAR_SET_OPAQUE_TOKEN)
    return SHELL_WORD_SCALAR_SET_OPAQUE;
  if (token == FLOW_SCALAR_SET_NONEMPTY_TOKEN)
    return SHELL_WORD_SCALAR_SET_NONEMPTY;
  return token != SHELL_FLOW_NO_OWNER &&
                 shell_flow_literal_scalar_catalog_bytes(catalog, token, bytes,
                                                         length)
             ? SHELL_WORD_SCALAR_SET
             : SHELL_WORD_SCALAR_UNKNOWN;
}

static shell_word_scalar_binding_t
flow_catalog_binding_at(const char *name, size_t width, const char **bytes,
                        size_t *length, void *context) {
  flow_catalog_lookup_t *query = context;
  for (uint8_t j = 0; j < query->count; ++j)
    if (query->name[j].length == width &&
        !memcmp(query->name[j].name, name, width))
      return flow_catalog_token_binding(query->catalog, query->token[j], bytes,
                                        length);
  if (!*query->budget || !shell_flow_literal_scalar_catalog_has_target(
                             query->catalog, name, width))
    return SHELL_WORD_SCALAR_UNKNOWN;
  if (!flow_catalog_charge(8u * query->flow->point_count, query->remaining,
                           query->limited))
    return SHELL_WORD_SCALAR_UNKNOWN;
  --*query->budget;
  uint8_t saved[SHELL_FLOW_MAX_POINTS] = {0};
  uint16_t attributes[SHELL_FLOW_MAX_POINTS] = {0};
  flow_job_state_t state = {.saved = saved,
                            .attributes = attributes,
                            .name = name,
                            .length = width,
                            .literal_values = query->catalog->representatives,
                            .literal_writes = query->catalog->writes,
                            .literal_copies = query->catalog->copies,
                            .literal_equalities = query->catalog->equalities,
                            .literal_catalog = query->catalog};
  uint8_t *histories = flow_prepare_job_copies(query->dep, query->flow, &state);
  flow_job_propagate(query->dep, query->flow, query->schedule, &state);
  free(histories);
  bool clean = state.last[query->at] && !(attributes[query->at] & 1u);
  uint8_t token =
      clean && saved[query->at] &&
              saved[query->at] <=
                  query->dep->node_count + query->catalog->read_value_count
          ? saved[query->at] - 1u
      : clean && (saved[query->at] == FLOW_SCALAR_UNSET_TOKEN ||
                  saved[query->at] == FLOW_SCALAR_SET_OPAQUE_TOKEN ||
                  saved[query->at] == FLOW_SCALAR_SET_NONEMPTY_TOKEN ||
                  saved[query->at] == FLOW_SCALAR_NULLISH_TOKEN ||
                  saved[query->at] == FLOW_SCALAR_SET_EMPTY_TOKEN ||
                  flow_scalar_byte_count_token(saved[query->at]))
          ? saved[query->at]
          : SHELL_FLOW_NO_OWNER;
  if (query->count < SHELL_WORD_REFERENCE_SLOTS) {
    query->name[query->count] = (shell_dep_printf_scalar_ref_t){name, width};
    query->token[query->count++] = token;
  }
  return flow_catalog_token_binding(query->catalog, token, bytes, length);
}

static bool flow_catalog_lookup_at(const char *name, size_t width,
                                   const char **bytes, size_t *length,
                                   void *context) {
  return flow_catalog_binding_at(name, width, bytes, length, context) ==
         SHELL_WORD_SCALAR_SET;
}

/* A direct copy does not create another byte class. On a request for
 * that actual store document's value, borrow the source token from its
 * incoming successful store point, including a converged cyclic graph
 * when every represented arrival agrees. The result remains in the
 * caller's immutable catalog, without a new name/point table. */
bool shell_flow_literal_scalar_document_copy_bytes(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_schedule_t *schedule,
    const shell_flow_literal_scalar_catalog_t *catalog, uint8_t document,
    const char **bytes, size_t *length, uint32_t *remaining, bool *limited) {
  *limited = false;
  if (document >= dep->node_count)
    return false;
  const char *name;
  size_t width;
  bool builtin = dep->nodes[document].type == SHELL_NODE_CMD;
  if (builtin) {
    const shell_dep_printf_scalar_ref_t *copy = &catalog->copies[document];
    if (!copy->name || !catalog->writes[document].name)
      return false;
    name = copy->name;
    width = copy->length;
  } else if (dep->nodes[document].type != SHELL_NODE_DOC ||
             !shell_dep_job_copy_document(&dep->nodes[document].doc, &name,
                                          &width))
    return false;
  if (!flow_catalog_charge(flow->point_count, remaining, limited))
    return false;
  uint16_t selected = SHELL_FLOW_NO_POINT;
  for (uint16_t at = 0; at < flow->point_count; ++at) {
    const shell_flow_point_t *point = &flow->points[at];
    bool matches =
        builtin ? point->kind == SHELL_FLOW_INVOKE && point->owner == document
                : point->kind == SHELL_FLOW_JOB_CAPTURE &&
                      point->job_capture_document == document;
    if (!matches)
      continue;
    if (selected != SHELL_FLOW_NO_POINT)
      return false;
    selected = at;
  }
  if (selected == SHELL_FLOW_NO_POINT)
    return false;
  unsigned budget = 1u;
  flow_catalog_lookup_t query = {.dep = dep,
                                 .flow = flow,
                                 .schedule = schedule,
                                 .catalog = catalog,
                                 .at = selected,
                                 .budget = &budget,
                                 .remaining = remaining,
                                 .limited = limited};
  return flow_catalog_lookup_at(name, width, bytes, length, &query);
}

/* Most direct copies need no materialized alias at all. Only an actual
 * admitted unset source can need the distinct empty result of a successful
 * plain scalar expansion; skip needless traversals for other copies. */
static SHELL_NONNULL(1, 2, 3) bool flow_catalog_may_unset_name(
    const shell_dep_graph_t *dep,
    const shell_flow_literal_scalar_catalog_t *catalog, const char *name,
    size_t width) {
  for (uint8_t owner = shell_flow_owner_next(&catalog->unset_writers, 0u);
       owner != SHELL_FLOW_NO_OWNER;
       owner = shell_flow_owner_next(&catalog->unset_writers,
                                     (uint8_t)(owner + 1u))) {
    const shell_dep_cmd_t *cmd = &dep->nodes[owner].cmd;
    if (shell_dep_env_matching_operand(cmd, SHELL_DEP_ENV_UNSET, name, width) <
        cmd->token_count)
      return true;
  }
  for (uint8_t owner = shell_flow_owner_next(&catalog->nullish_observers, 0u);
       owner != SHELL_FLOW_NO_OWNER;
       owner = shell_flow_owner_next(&catalog->nullish_observers,
                                     (uint8_t)(owner + 1u))) {
    shell_dep_scalar_string_test_t presence;
    if (shell_dep_scalar_string_test(&dep->nodes[owner].cmd, &presence) &&
        presence.name_length == width && !memcmp(presence.name, name, width))
      return true;
  }
  for (uint8_t owner = 0; owner < dep->node_count; ++owner) {
    const char *selected;
    size_t selected_width;
    bool success;
    if (dep->nodes[owner].type == SHELL_NODE_CMD &&
        shell_dep_scalar_presence_test(&dep->nodes[owner].cmd, &selected,
                                       &selected_width, &success) &&
        selected_width == width && !memcmp(selected, name, width))
      return true;
  }
  return false;
}

static SHELL_NONNULL(1, 3) const shell_dep_doc_t *flow_composed_document(
    const shell_dep_graph_t *dep, uint8_t id,
    const shell_flow_literal_scalar_catalog_t *catalog) {
  const shell_dep_doc_t *doc = &dep->nodes[id].doc;
  const char *name;
  size_t width;
  if (catalog->materialized_slot[id] || !doc->value ||
      shell_dep_job_capture_document(doc))
    return NULL;
  if (shell_dep_job_copy_document(doc, &name, &width))
    return flow_catalog_may_unset_name(dep, catalog, name, width) ? doc : NULL;
  unsigned positional;
  return (shell_word_passive_assignment_value(doc->value, doc->value_len) ||
          shell_word_positional_assignment_reference(doc->value, doc->value_len,
                                                     &positional) ||
          shell_word_passive_positional_assignment_value(doc->value,
                                                         doc->value_len))
             ? doc
             : NULL;
}

/* Return only actual selected final export writes and ordinary successful
 * store documents. Export RHS values are observed at invocation, before
 * the builtin can apply even its first operand. All links borrow the
 * catalog's existing incidence list rather than copying argv. */
static SHELL_NONNULL(1, 2, 3) uint8_t
    flow_composed_first(const shell_dep_graph_t *dep,
                        const shell_flow_point_t *point,
                        const shell_flow_literal_scalar_catalog_t *catalog) {
  if (point->kind == SHELL_FLOW_JOB_CAPTURE)
    return point->job_capture_document + 1u;
  if (point->kind == SHELL_FLOW_INVOKE && point->owner < dep->node_count)
    return catalog->export_head[point->owner];
  return 0u;
}

static SHELL_NONNULL(1, 3) uint8_t
    flow_composed_next(const shell_flow_point_t *point, uint8_t link,
                       const shell_flow_literal_scalar_catalog_t *catalog) {
  return point->kind == SHELL_FLOW_INVOKE ? catalog->export_next[link - 1u]
                                          : 0u;
}

static SHELL_NONNULL(1, 2, 3, 5) bool flow_composed_selected(
    const shell_dep_graph_t *dep, const shell_flow_point_t *point,
    const shell_flow_literal_scalar_catalog_t *catalog, uint8_t id,
    const shell_dep_doc_t *doc) {
  return point->kind != SHELL_FLOW_INVOKE ||
         flow_scalar_export_document(dep, catalog, point->owner, doc->name,
                                     doc->name_len) == id;
}

static SHELL_NONNULL(1, 3, 5) void flow_catalog_append_composed(
    shell_flow_literal_scalar_catalog_t *catalog, uint8_t id, const char *bytes,
    size_t length, unsigned *used) {
  flow_literal_value_key_t *keys = catalog->materialized;
  keys[*used].document = id;
  keys[*used].length = (uint16_t)length;
  memcpy(keys[*used].bytes, bytes, length);
  catalog->representatives[id] = id + 1u;
  catalog->materialized_slot[id] = (uint8_t)(++*used);
}

static SHELL_NONNULL(1, 3, 5) void flow_catalog_intern_composed(
    shell_flow_literal_scalar_catalog_t *catalog, uint8_t id, const char *bytes,
    size_t length, unsigned *used) {
  flow_literal_value_key_t *keys = catalog->materialized;
  for (unsigned j = 0; j < *used; ++j)
    if (keys[j].length == length && !memcmp(keys[j].bytes, bytes, length)) {
      catalog->representatives[id] = catalog->representatives[keys[j].document];
      catalog->materialized_slot[id] = (uint8_t)(j + 1u);
      return;
    }
  flow_catalog_append_composed(catalog, id, bytes, length, used);
}

typedef struct {
  const shell_dep_cmd_t *cmd;
  flow_catalog_contributor_set_t set;
  bool incomplete;
} flow_printf_contributor_capture_t;

static void flow_capture_printf_contributors(
    uint32_t token, const shell_word_reference_set_t *refs, void *context) {
  flow_printf_contributor_capture_t *capture = context;
  if (!refs || token >= capture->cmd->token_count || capture->incomplete) {
    capture->incomplete = true;
    return;
  }
  for (uint8_t j = 0; j < refs->count; ++j) {
    shell_word_reference_span_t ref = refs->spans[j];
    const char *name = capture->cmd->tokens[token] + ref.offset;
    uint8_t i = 0u;
    for (; i < capture->set.refs.count; ++i) {
      shell_word_reference_span_t previous = capture->set.refs.spans[i];
      if (previous.length == ref.length &&
          !memcmp(capture->cmd->tokens[capture->set.token[i]] + previous.offset,
                  name, ref.length))
        break;
    }
    if (i < capture->set.refs.count)
      continue;
    if (i == SHELL_WORD_REFERENCE_SLOTS) {
      capture->incomplete = true;
      return;
    }
    capture->set.token[i] = (uint8_t)token;
    capture->set.refs.spans[i] = ref;
    ++capture->set.refs.count;
  }
}

static SHELL_NONNULL(1, 2) bool flow_catalog_printf_unset_copy_candidate(
    const shell_dep_graph_t *dep,
    const shell_flow_literal_scalar_catalog_t *catalog, uint8_t owner) {
  const shell_dep_printf_scalar_ref_t *copy = &catalog->copies[owner];
  return copy->name &&
         flow_catalog_may_unset_name(dep, catalog, copy->name, copy->length);
}

/* Publish the actual writer name independently of rendered data. The
 * target borrows a stable incoming byte class in this catalog; its
 * successful value can still remain unknown. */
static SHELL_NONNULL(1, 3) bool flow_catalog_bind_printf_writer(
    shell_flow_literal_scalar_catalog_t *catalog, uint8_t owner,
    const shell_dep_printf_assignment_request_t *write) {
  if (catalog->writes[owner].name)
    return true;
  catalog->writes[owner] = *write;
  flow_catalog_add_target_name(catalog, write->name, write->name_length);
  catalog->target_count =
      flow_scalar_names_unique(catalog->target, catalog->target_count);
  return true;
}

/* An auxiliary actual value can borrow an existing canonical key
 * without consuming a spare class ID. Otherwise allocate one catalog-only
 * ID, limited by the actual graph census and independently charged work.
 * Return a typed presence/count when exact bytes do not fit. */
static SHELL_NONNULL(1, 2, 3, 5, 7, 8) uint8_t
    flow_catalog_intern_auxiliary(const shell_dep_graph_t *dep,
                                  shell_flow_literal_scalar_catalog_t *catalog,
                                  const char *bytes, size_t length,
                                  unsigned *used, unsigned capacity,
                                  uint32_t *remaining, bool *limited) {
  if (!length)
    return FLOW_SCALAR_SET_EMPTY_TOKEN;
  const flow_literal_value_key_t *keys = catalog->materialized;
  for (unsigned j = 0; j < *used; ++j) {
    if (!flow_catalog_charge(1u, remaining, limited))
      return SHELL_FLOW_NO_OWNER;
    if (keys[j].length == length && !memcmp(keys[j].bytes, bytes, length))
      return catalog->representatives[keys[j].document];
  }
  if (*used < capacity &&
      dep->node_count + catalog->read_value_count < SHELL_DEP_MAX_NODES) {
    uint8_t id = (uint8_t)(dep->node_count + catalog->read_value_count++);
    flow_catalog_append_composed(catalog, id, bytes, length, used);
    return id + 1u;
  }
  return length <= FLOW_SCALAR_BYTE_COUNT_MAX
             ? (uint8_t)(FLOW_SCALAR_BYTE_COUNT_BASE + length)
             : FLOW_SCALAR_SET_NONEMPTY_TOKEN;
}

static shell_word_scalar_binding_t flow_catalog_replacement_binding(
    uint8_t owner, const char *name, size_t width, const char **value,
    size_t *length, uint32_t *remaining, bool *limited, void *context) {
  flow_catalog_lookup_t *base = context;
  if (base->flow->points[base->at].owner == owner)
    return flow_catalog_binding_at(name, width, value, length, base);
  uint16_t at = SHELL_FLOW_NO_POINT;
  for (uint16_t j = 0; j < base->schedule->order.count; ++j) {
    uint16_t candidate = base->schedule->order.points[j];
    if (!flow_catalog_charge(1u, remaining, limited))
      return SHELL_WORD_SCALAR_UNKNOWN;
    if (base->flow->points[candidate].owner != owner ||
        base->flow->points[candidate].kind != SHELL_FLOW_INVOKE)
      continue;
    if (at != SHELL_FLOW_NO_POINT)
      return SHELL_WORD_SCALAR_UNKNOWN;
    at = candidate;
  }
  if (at == SHELL_FLOW_NO_POINT)
    return SHELL_WORD_SCALAR_UNKNOWN;
  flow_catalog_lookup_t input = *base;
  input.at = at;
  input.count = 0u;
  input.remaining = remaining;
  input.limited = limited;
  return flow_catalog_binding_at(name, width, value, length, &input);
}

static SHELL_NONNULL(1, 2, 4, 5, 7, 8) bool flow_catalog_materialize_read_fields(
    const shell_dep_graph_t *dep, shell_flow_literal_scalar_catalog_t *catalog,
    uint8_t owner, const shell_dep_read_literal_fields_t *frame, unsigned *used,
    unsigned capacity, uint32_t *remaining, bool *limited) {
  if (!flow_catalog_charge(frame->count, remaining, limited))
    return false;
  const shell_dep_cmd_t *cmd = &dep->nodes[owner].cmd;
  shell_dep_read_literal_value_t primary;
  char bytes[256];
  size_t length;
  if (*used < capacity &&
      shell_dep_read_literal_fields_primary(cmd, frame, &primary, bytes,
                                            sizeof bytes, &length)) {
    catalog->writes[owner] = (shell_dep_printf_assignment_request_t){
        primary.name, primary.name_length};
    if (!frame->complete)
      shell_flow_owner_insert(&catalog->assigned_read_failures, owner);
    else
      catalog->assigned_read_failures.bits[owner / 8u] &=
          (uint8_t)~(1u << (owner % 8u));
    flow_catalog_intern_composed(catalog, owner, bytes, length, used);
  }
  if (frame->count == 1u)
    return true;
  unsigned needed = catalog->read_fact_count + frame->count;
  flow_read_target_fact_t *facts =
      realloc(catalog->read_facts, needed * sizeof *facts);
  if (!facts)
    return true;
  catalog->read_facts = facts;
  catalog->read_fact_start[owner] = catalog->read_fact_count + 1u;
  catalog->read_fact_width[owner] = frame->count;
  for (unsigned j = 0; j < frame->count; ++j) {
    const shell_dep_read_literal_field_t *field = &frame->fields[j];
    uint8_t value = flow_catalog_intern_auxiliary(
        dep, catalog, frame->bytes + field->offset, field->length, used,
        capacity, remaining, limited);
    facts[catalog->read_fact_count++] =
        (flow_read_target_fact_t){field->target_token, value};
  }
  return !*limited;
}

/* This runs only when a reaching-value catalog has been requested and
 * actual composed store occurrences exist. One reachable DAG schedule
 * orders the write recipes; RHS names borrow the same scalar transfer
 * engine at the actual incoming store point. No all-name state matrix,
 * no recursive query, and no refinement of a cyclic occurrence. A
 * bounded query budget leaves later or unsupported values opaque. */
static SHELL_NONNULL(1, 2, 3, 4) bool flow_catalog_materialize_stores(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    shell_flow_literal_scalar_catalog_t *catalog, uint32_t *remaining) {
  unsigned candidates = 0u, used = 0u;
  for (uint16_t at = 0; at < flow->point_count; ++at) {
    const shell_flow_point_t *point = &flow->points[at];
    if (point->kind == SHELL_FLOW_INVOKE &&
        catalog->read_dynamic_ifs[point->owner]) {
      shell_dep_read_target_index_t targets;
      if (shell_dep_read_static_target_index(&dep->nodes[point->owner].cmd,
                                             &targets))
        candidates += targets.implicit ? 1u : targets.count;
    }
    if (point->kind == SHELL_FLOW_INVOKE &&
        (shell_flow_owner_contains(&catalog->bound_printf, point->owner) ||
         flow_catalog_printf_unset_copy_candidate(dep, catalog, point->owner)))
      ++candidates;
    if (point->kind == SHELL_FLOW_INVOKE &&
        shell_flow_owner_contains(&catalog->fresh_getopts, point->owner) &&
        catalog->writes[point->owner].name &&
        (!catalog->materialized_slot[point->owner] ||
         catalog->getopts_optarg[point->owner] ==
             FLOW_SCALAR_SET_OPAQUE_TOKEN ||
         (shell_flow_owner_contains(&catalog->getopts_parent_cursor,
                                    point->owner) &&
          !catalog->getopts_optind[point->owner])))
      candidates +=
          3u; /* Option and its two independent implicit scalar stores. */
    for (uint8_t link = flow_composed_first(dep, point, catalog); link;
         link = flow_composed_next(point, link, catalog)) {
      uint8_t id = link - 1u;
      const shell_dep_doc_t *doc = flow_composed_document(dep, id, catalog);
      candidates += doc && flow_composed_selected(dep, point, catalog, id, doc);
    }
  }
  if (!candidates)
    return true;
  for (uint8_t id = 0; id < dep->node_count + catalog->read_value_count; ++id)
    if (catalog->materialized_slot[id] > used)
      used = catalog->materialized_slot[id];
  shell_flow_point_set_t reached;
  shell_flow_schedule_t schedule;
  shell_flow_forward_index(flow, SHELL_FLOW_ENTRY_ID, &reached);
  shell_flow_schedule_build(flow, &reached, &schedule);
  if (!schedule.acyclic)
    return true;
  unsigned capacity = used + candidates;
  if (capacity > SHELL_DEP_MAX_NODES)
    capacity = SHELL_DEP_MAX_NODES;
  flow_literal_value_key_t *keys =
      realloc(catalog->materialized, capacity * sizeof *keys);
  if (!keys)
    return true;
  catalog->materialized = keys;
  unsigned budget = 2u * dep->node_count;
  bool limited = false;
  shell_flow_positional_frame_t positional[SHELL_DEP_MAX_NODES];
  bool positional_ready = false;
  for (uint16_t j = 0; j < schedule.order.count && budget && !limited; ++j) {
    uint16_t at = schedule.order.points[j];
    const shell_flow_point_t *point = &flow->points[at];
    flow_catalog_lookup_t query = {.dep = dep,
                                   .flow = flow,
                                   .schedule = &schedule,
                                   .catalog = catalog,
                                   .at = at,
                                   .budget = &budget,
                                   .remaining = remaining,
                                   .limited = &limited};
    if (point->kind == SHELL_FLOW_INVOKE && !limited && used < capacity &&
        catalog->read_dynamic_ifs[point->owner]) {
      const shell_dep_doc_t *ifs =
          &dep->nodes[catalog->read_dynamic_ifs[point->owner] - 1u].doc;
      char bytes[256];
      size_t length;
      shell_word_reference_set_t contributors;
      shell_dep_read_literal_fields_t frame;
      if (flow_catalog_charge(ifs->value_len + 1u, remaining, &limited) &&
          shell_word_collect_completed_binding_references(
              ifs->value, ifs->value_len, flow_catalog_binding_at, &query,
              dep->entry_character_mode, true, bytes, sizeof bytes, &length,
              &contributors) != SHELL_WORD_REFERENCES_UNPROVED &&
          shell_dep_read_local_literal_fields_bound_ifs(
              dep, point->owner, bytes, length, &frame) &&
          (frame.complete ||
           shell_flow_owner_contains(&catalog->assigned_read_failures,
                                     point->owner) ||
           shell_flow_owner_contains(&catalog->multi_read_assigned_failures,
                                     point->owner))) {
        (void)flow_catalog_materialize_read_fields(dep, catalog, point->owner,
                                                   &frame, &used, capacity,
                                                   remaining, &limited);
      }
    }
    if (point->kind == SHELL_FLOW_INVOKE && !limited && used < capacity &&
        shell_flow_owner_contains(&catalog->fresh_getopts, point->owner) &&
        catalog->writes[point->owner].name &&
        (!catalog->materialized_slot[point->owner] ||
         catalog->getopts_optarg[point->owner] ==
             FLOW_SCALAR_SET_OPAQUE_TOKEN ||
         (shell_flow_owner_contains(&catalog->getopts_parent_cursor,
                                    point->owner) &&
          !catalog->getopts_optind[point->owner]))) {
      const shell_dep_cmd_t *cmd = &dep->nodes[point->owner].cmd;
      for (uint32_t token = cmd->effective_command_token + 1u;
           token < cmd->token_count; ++token)
        if (!flow_catalog_charge(cmd->token_lens[token] + 1u, remaining,
                                 &limited))
          break;
      shell_dep_getopts_fresh_result_t result;
      bool resolved = !limited && shell_dep_getopts_fresh_bound_result(
                                      cmd, &result, flow_catalog_binding_at,
                                      &query, dep->entry_character_mode);
      unsigned first, fixed, vectors;
      if ((!resolved ||
           (result.optarg_present && !result.optarg_bytes_known)) &&
          !limited &&
          (shell_dep_getopts_form(cmd) == SHELL_DEP_GETOPTS_POSITIONAL ||
           shell_dep_getopts_explicit_vector_data(cmd, &first, &fixed,
                                                  &vectors))) {
        if (!positional_ready) {
          if (!shell_flow_positional_frames_limited(dep, flow, &schedule,
                                                    positional, remaining))
            return false;
          positional_ready = true;
        }
        {
          flow_getopts_actual_data_t actual = {
              dep,       flow,
              &schedule, positional,
              remaining, point->owner,
              false,     flow_catalog_replacement_binding,
              &query,    {.count = 0u}};
          shell_dep_getopts_fresh_result_t selected;
          bool exact =
              flow_getopts_actual_plan(&actual) &&
              shell_dep_getopts_reached_result_at(
                  cmd, actual.plan.count, flow_getopts_actual_data_read,
                  flow_getopts_actual_optstring_read, &actual,
                  (shell_dep_getopts_cursor_t){0u, 1u}, &selected);
          if (exact) {
            result = selected;
            resolved = true;
          }
          if (actual.limited)
            limited = true;
        }
      }
      if (!limited && resolved &&
          result.target.name_length ==
              catalog->writes[point->owner].name_length &&
          !memcmp(result.target.name, catalog->writes[point->owner].name,
                  result.target.name_length)) {
        char option = (char)result.option;
        catalog->getopts_optarg[point->owner] =
            flow_getopts_optarg_token(&result);
        flow_catalog_intern_composed(catalog, point->owner, &option, 1u, &used);
        if (result.optarg_bytes_known)
          catalog->getopts_optarg[point->owner] = flow_catalog_intern_auxiliary(
              dep, catalog, result.optarg_bytes, result.optarg_length, &used,
              capacity, remaining, &limited);
        if (shell_flow_owner_contains(&catalog->getopts_parent_cursor,
                                      point->owner)) {
          char decimal[3];
          size_t digits = flow_getopts_cursor_decimal(decimal, result.next);
          catalog->getopts_optind[point->owner] = flow_catalog_intern_auxiliary(
              dep, catalog, decimal, digits, &used, capacity, remaining,
              &limited);
        }
        if (result.raw_return == SHELL_DEP_RETURN_FAILURE)
          shell_flow_owner_insert(&catalog->getopts_terminal_failures,
                                  point->owner);
      }
    }
    if (point->kind == SHELL_FLOW_INVOKE && used < capacity &&
        (shell_flow_owner_contains(&catalog->bound_printf, point->owner) ||
         flow_catalog_printf_unset_copy_candidate(dep, catalog,
                                                  point->owner)) &&
        !catalog->materialized_slot[point->owner]) {
      const shell_dep_cmd_t *cmd = &dep->nodes[point->owner].cmd;
      for (uint32_t token = cmd->effective_command_token + 1u;
           token < cmd->token_count; ++token)
        if (!flow_catalog_charge(cmd->token_lens[token] + 1u, remaining,
                                 &limited))
          break;
      shell_dep_printf_assignment_request_t write;
      if (!limited && !catalog->writes[point->owner].name &&
          shell_dep_printf_resolved_dynamic_assignment_request(
              dep, point->owner, &write, flow_catalog_lookup_at, &query))
        (void)flow_catalog_bind_printf_writer(catalog, point->owner, &write);
      if (catalog->writes[point->owner].name &&
          !catalog->copies[point->owner].name &&
          shell_dep_printf_dynamic_copy_source(dep, point->owner,
                                               &catalog->copies[point->owner]))
        flow_catalog_add_copy_source(catalog,
                                     catalog->copies[point->owner].name,
                                     catalog->copies[point->owner].length);
      if (catalog->writes[point->owner].name &&
          !catalog->copies[point->owner].name)
        flow_catalog_add_printf_contributors(dep, catalog, point->owner);
      const shell_dep_printf_scalar_ref_t *copy =
          &catalog->copies[point->owner];
      const char *actual;
      size_t actual_length;
      shell_word_scalar_binding_t binding = SHELL_WORD_SCALAR_UNKNOWN;
      if (!limited && catalog->writes[point->owner].name && copy->name)
        binding = flow_catalog_binding_at(copy->name, copy->length, &actual,
                                          &actual_length, &query);
      if (binding == SHELL_WORD_SCALAR_UNSET ||
          binding == SHELL_WORD_SCALAR_EMPTY_OR_UNSET) {
        /* Actual successful bare %s of an unset scalar supplies a set
         * empty destination, never an unset destination. */
        flow_catalog_intern_composed(catalog, point->owner, "", 0u, &used);
        continue;
      }
      char bytes[sizeof(((flow_literal_value_key_t *)0)->bytes)];
      size_t written;
      flow_printf_contributor_capture_t capture = {.cmd = cmd};
      if (!limited && catalog->writes[point->owner].name &&
          shell_dep_printf_bound_assignment_binding_bytes(
              dep, point->owner, &write, bytes, sizeof bytes, &written,
              flow_catalog_binding_at, &query,
              flow_catalog_contributors(catalog, point->owner)
                  ? NULL
                  : flow_capture_printf_contributors,
              &capture)) {
        flow_catalog_intern_composed(catalog, point->owner, bytes, written,
                                     &used);
        if (!capture.incomplete)
          flow_catalog_add_contributor_set(dep, catalog, point->owner,
                                           &capture.set);
      }
    }
    for (uint8_t link = flow_composed_first(dep, point, catalog);
         link && budget && !limited;
         link = flow_composed_next(point, link, catalog)) {
      uint8_t id = link - 1u;
      const shell_dep_doc_t *doc = flow_composed_document(dep, id, catalog);
      if (!doc || used == capacity ||
          !flow_composed_selected(dep, point, catalog, id, doc))
        continue;
      if (doc->value_len == UINT32_MAX ||
          !flow_catalog_charge(doc->value_len + 1u, remaining, &limited))
        break;
      const char *source, *actual;
      size_t width, size;
      if (shell_dep_job_copy_document(doc, &source, &width)) {
        shell_word_scalar_binding_t binding =
            flow_catalog_binding_at(source, width, &actual, &size, &query);
        if (binding == SHELL_WORD_SCALAR_UNSET ||
            binding == SHELL_WORD_SCALAR_EMPTY_OR_UNSET)
          flow_catalog_intern_composed(catalog, id, "", 0u, &used);
        continue;
      }
      char bytes[sizeof(((flow_literal_value_key_t *)0)->bytes)];
      size_t written;
      unsigned index;
      if (shell_word_positional_assignment_reference(doc->value, doc->value_len,
                                                     &index)) {
        if (!positional_ready) {
          if (!shell_flow_positional_frames_limited(dep, flow, &schedule,
                                                    positional, remaining))
            return false;
          positional_ready = true;
        }
        char actual[SHELL_REACHED_VECTOR_CAPACITY];
        bool exact = reached_positional_scalar_bytes(
            dep, positional[point->owner], index, actual, &written, remaining,
            &limited);
        if (!exact && index && !limited &&
            positional[point->owner].owner == SHELL_FLOW_NO_OWNER) {
          if (!shell_reached_positional_scalar_with_bindings_limited(
                  dep, flow, &schedule, positional, point->owner, index, actual,
                  sizeof actual, &written, &exact, remaining,
                  flow_catalog_replacement_binding, &query))
            return false;
        }
        if (exact && written <= sizeof bytes) {
          flow_catalog_intern_composed(catalog, id, actual, written, &used);
        } else if (!limited) {
          /* Only the selected successful store gains this fact. A missing
           * positional read is empty if expansion actually completes;
           * nounset failure never certifies the destination. */
          shell_flow_positional_frame_t frame = positional[point->owner];
          if (index && shell_flow_positional_maximum(frame) != UINT8_MAX &&
              index > shell_flow_positional_maximum(frame))
            flow_catalog_intern_composed(catalog, id, "", 0u, &used);
          else {
            catalog->representatives[id] = !index
                                               ? FLOW_SCALAR_SET_NONEMPTY_TOKEN
                                               : FLOW_SCALAR_SET_OPAQUE_TOKEN;
            if (index && frame.owner == SHELL_FLOW_NO_OWNER) {
              bool measured;
              if (!shell_reached_positional_field_extent_limited(
                      dep, flow, &schedule, positional, point->owner, index,
                      &written, &measured, remaining,
                      flow_catalog_replacement_binding, &query))
                return false;
              if (measured && written && written <= FLOW_SCALAR_BYTE_COUNT_MAX)
                catalog->representatives[id] =
                    (uint8_t)(FLOW_SCALAR_BYTE_COUNT_BASE + written);
              else if (!measured) {
                bool nonempty;
                if (!shell_reached_positional_field_nonempty_limited(
                        dep, flow, &schedule, positional, point->owner, index,
                        &nonempty, &measured, remaining,
                        flow_catalog_replacement_binding, &query))
                  return false;
                if (measured && nonempty)
                  catalog->representatives[id] = FLOW_SCALAR_SET_NONEMPTY_TOKEN;
              }
            }
          }
        }
        continue;
      }
      if (!shell_word_passive_assignment_value(doc->value, doc->value_len) &&
          shell_word_passive_positional_assignment_value(doc->value,
                                                         doc->value_len)) {
        if (!positional_ready) {
          if (!shell_flow_positional_frames_limited(dep, flow, &schedule,
                                                    positional, remaining))
            return false;
          positional_ready = true;
        }
        selected_replacement_composition_t input = {
            .dep = dep,
            .flow = flow,
            .schedule = &schedule,
            .frames = positional,
            .frame = positional[point->owner],
            .remaining = remaining,
            .owner = point->owner,
            .lookup = flow_catalog_replacement_binding,
            .lookup_context = &query};
        shell_word_reference_set_t contributors;
        shell_word_references_status_t rendered =
            shell_word_collect_completed_positional_references(
                doc->value, doc->value_len, selected_replacement_named,
                selected_replacement_position, &input,
                dep->entry_character_mode, true, bytes, sizeof bytes, &written,
                &contributors);
        if (rendered != SHELL_WORD_REFERENCES_UNPROVED) {
          flow_catalog_intern_composed(catalog, id, bytes, written, &used);
          if (rendered == SHELL_WORD_REFERENCES_COMPLETE)
            flow_catalog_add_contributors(dep, catalog, id, &contributors);
        } else if (!input.limited) {
          input.measure = true;
          if (shell_word_measure_completed_positional_value(
                  doc->value, doc->value_len, selected_replacement_named,
                  selected_replacement_position, &input,
                  dep->entry_character_mode, true, &written)) {
            if (!written)
              flow_catalog_intern_composed(catalog, id, "", 0u, &used);
            else if (written <= FLOW_SCALAR_BYTE_COUNT_MAX)
              catalog->representatives[id] =
                  (uint8_t)(FLOW_SCALAR_BYTE_COUNT_BASE + written);
          }
        }
        if (input.limited)
          return false;
        continue;
      }
      shell_word_reference_set_t contributors;
      shell_word_references_status_t rendered =
          shell_word_collect_completed_binding_references(
              doc->value, doc->value_len, flow_catalog_binding_at, &query,
              dep->entry_character_mode, true, bytes, sizeof bytes, &written,
              &contributors);
      if (rendered != SHELL_WORD_REFERENCES_UNPROVED) {
        flow_catalog_intern_composed(catalog, id, bytes, written, &used);
        if (rendered == SHELL_WORD_REFERENCES_COMPLETE)
          flow_catalog_add_contributors(dep, catalog, id, &contributors);
      } else if (flow_catalog_charge(doc->value_len, remaining, &limited) &&
                 shell_word_measure_completed_binding_value(
                     doc->value, doc->value_len, flow_catalog_binding_at,
                     &query, dep->entry_character_mode, true, &written) &&
                 written > 0u && written <= FLOW_SCALAR_BYTE_COUNT_MAX) {
        /* This is an actual successful store's value class, not a byte
         * arena slot. No contributor set is published from measurement. */
        catalog->representatives[id] =
            (uint8_t)(FLOW_SCALAR_BYTE_COUNT_BASE + written);
      }
    }
  }
  if (!used) {
    free(catalog->materialized);
    catalog->materialized = NULL;
  }
  return !limited;
}

/* Identical launch coverage for exact values and symbolic copy origin. */
static SHELL_NONNULL(1) bool flow_scalar_launch_snapshot_admitted(
    const shell_dep_graph_t *dep, uint8_t owner,
    const shell_flow_owner_set_t *enclosing_setup) {
  const shell_dep_cmd_t *cmd = &dep->nodes[owner].cmd;
  return !(!cmd->status_async_atom || !cmd->backgrounded ||
           (cmd->group_depth &&
            (!enclosing_setup ||
             shell_flow_owner_contains(enclosing_setup, owner))) ||
           (cmd->group_kinds & SHELL_GROUP_SUBSHELL) || cmd->status_pipeline ||
           cmd->has_redirections || cmd->kind != SHELL_COMMAND_SIMPLE ||
           !cmd->effective_command_known ||
           cmd->effective_command_wrapper != SHELL_DEP_COMMAND_DIRECT ||
           cmd->effective_command_token);
}

static SHELL_NONNULL(1, 4, 5) void flow_scalar_observe_value(
    const shell_flow_literal_scalar_catalog_t *catalog, uint8_t owner,
    uint8_t doc, uint8_t *documents, shell_flow_owner_set_t *seen) {
  if (shell_flow_owner_contains(seen, owner))
    documents[owner] = flow_scalar_join(catalog, documents[owner], doc, false);
  else
    documents[owner] = doc;
  shell_flow_owner_insert(seen, owner);
}

void shell_flow_literal_scalar_binding_scoped(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule,
    const shell_flow_literal_scalar_catalog_t *catalog, const char *name,
    size_t length, const shell_flow_owner_set_t *enclosing_setup,
    uint8_t documents[SHELL_DEP_MAX_NODES], shell_flow_owner_set_t *unset,
    shell_flow_owner_set_t *set_opaque, shell_flow_owner_set_t *set_nonempty,
    shell_flow_owner_set_t *nullish, shell_flow_owner_set_t *set_empty,
    uint8_t byte_counts[SHELL_DEP_MAX_NODES]) {
  if (unset)
    *unset = (shell_flow_owner_set_t){0};
  if (set_opaque)
    *set_opaque = (shell_flow_owner_set_t){0};
  if (set_nonempty)
    *set_nonempty = (shell_flow_owner_set_t){0};
  if (nullish)
    *nullish = (shell_flow_owner_set_t){0};
  if (set_empty)
    *set_empty = (shell_flow_owner_set_t){0};
  if (byte_counts)
    memset(byte_counts, 0, SHELL_DEP_MAX_NODES);
  if (!shell_flow_literal_scalar_catalog_has_target(catalog, name, length)) {
    memset(documents, SHELL_FLOW_NO_OWNER, SHELL_DEP_MAX_NODES);
    return;
  }
  uint8_t saved[SHELL_FLOW_MAX_POINTS] = {0};
  uint16_t attributes[SHELL_FLOW_MAX_POINTS] = {0};
  flow_job_state_t state = {.saved = saved,
                            .attributes = attributes,
                            .name = name,
                            .length = length,
                            .literal_values = catalog->representatives,
                            .literal_writes = catalog->writes,
                            .literal_copies = catalog->copies,
                            .literal_equalities = catalog->equalities,
                            .literal_catalog = catalog};
  uint8_t *histories = flow_prepare_job_copies(dep, flow, &state);
  flow_job_propagate(dep, flow, schedule, &state);
  free(histories);
  memset(documents, SHELL_FLOW_NO_OWNER, SHELL_DEP_MAX_NODES);
  shell_flow_owner_set_t seen = {0};
  unsigned invocation_end = commands->invocation_count;
  unsigned launch_end = invocation_end + commands->async_launch_count;
  for (uint16_t j = 0; j < launch_end + flow->point_count; ++j) {
    uint16_t at;
    if (j < invocation_end) {
      at = commands->invocation[j];
    } else if (j < launch_end) {
      at = commands->async_launch[j - invocation_end];
      if (!flow_scalar_launch_snapshot_admitted(dep, flow->points[at].owner,
                                                enclosing_setup))
        continue;
    } else {
      at = j - launch_end;
      if (flow->points[at].kind != SHELL_FLOW_PREDICATE || !state.last[at])
        continue;
    }
    uint8_t owner = flow->points[at].owner;
    const shell_dep_cmd_t *cmd = &dep->nodes[owner].cmd;
    bool clean = !(attributes[at] & 1u) && !cmd->status_pipeline &&
                 !(cmd->group_kinds & SHELL_GROUP_SUBSHELL);
    uint8_t doc =
        clean && saved[at] &&
                saved[at] <= dep->node_count + catalog->read_value_count
            ? saved[at] - 1u
        : clean && (saved[at] == FLOW_SCALAR_UNSET_TOKEN ||
                    saved[at] == FLOW_SCALAR_SET_OPAQUE_TOKEN ||
                    saved[at] == FLOW_SCALAR_SET_NONEMPTY_TOKEN ||
                    saved[at] == FLOW_SCALAR_NULLISH_TOKEN ||
                    saved[at] == FLOW_SCALAR_SET_EMPTY_TOKEN ||
                    flow_scalar_byte_count_token(saved[at]))
            ? saved[at]
            : SHELL_FLOW_NO_OWNER;
    flow_scalar_observe_value(catalog, owner, doc, documents, &seen);
  }
  /* The same sparse launch cohort walk used for inherited environment
   * observations; the incoming scalar state precedes its continuation.
   * Later parent points still see the existing pipeline barrier. */
  uint16_t cursor = 0;
  for (uint16_t at; (at = flow_next_launch_cohort(dep, flow, &cursor)) !=
                    SHELL_FLOW_NO_POINT;) {
    if (!state.last[at])
      continue;
    uint8_t doc =
        !(attributes[at] & 1u) && saved[at] &&
                saved[at] <= dep->node_count + catalog->read_value_count
            ? saved[at] - 1u
        : !(attributes[at] & 1u) &&
                (saved[at] == FLOW_SCALAR_UNSET_TOKEN ||
                 saved[at] == FLOW_SCALAR_SET_OPAQUE_TOKEN ||
                 saved[at] == FLOW_SCALAR_SET_NONEMPTY_TOKEN ||
                 saved[at] == FLOW_SCALAR_NULLISH_TOKEN ||
                 saved[at] == FLOW_SCALAR_SET_EMPTY_TOKEN ||
                 flow_scalar_byte_count_token(saved[at]))
            ? saved[at]
            : SHELL_FLOW_NO_OWNER;
    uint8_t member = flow->points[at].owner;
    for (uint8_t owner; (owner = flow_next_cohort_external(dep, &member)) !=
                        SHELL_FLOW_NO_OWNER;)
      if (flow_scalar_cohort_snapshot_admitted(&dep->nodes[owner].cmd))
        flow_scalar_observe_value(catalog, owner, doc, documents, &seen);
  }
  for (uint8_t owner = 0; owner < dep->node_count; ++owner)
    if (documents[owner] == FLOW_SCALAR_UNSET_TOKEN) {
      if (unset)
        shell_flow_owner_insert(unset, owner);
      documents[owner] = SHELL_FLOW_NO_OWNER;
    } else if (documents[owner] == FLOW_SCALAR_SET_OPAQUE_TOKEN) {
      if (set_opaque)
        shell_flow_owner_insert(set_opaque, owner);
      documents[owner] = SHELL_FLOW_NO_OWNER;
    } else if (documents[owner] == FLOW_SCALAR_SET_NONEMPTY_TOKEN ||
               flow_scalar_byte_count_token(documents[owner])) {
      if (byte_counts && flow_scalar_byte_count_token(documents[owner]))
        byte_counts[owner] = documents[owner] - FLOW_SCALAR_BYTE_COUNT_BASE;
      if (set_nonempty)
        shell_flow_owner_insert(set_nonempty, owner);
      documents[owner] = SHELL_FLOW_NO_OWNER;
    } else if (documents[owner] == FLOW_SCALAR_NULLISH_TOKEN) {
      if (nullish)
        shell_flow_owner_insert(nullish, owner);
      documents[owner] = SHELL_FLOW_NO_OWNER;
    } else if (documents[owner] == FLOW_SCALAR_SET_EMPTY_TOKEN) {
      if (set_empty)
        shell_flow_owner_insert(set_empty, owner);
      documents[owner] = SHELL_FLOW_NO_OWNER;
    }
}

void shell_flow_literal_scalar_origin_scoped(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule,
    const shell_flow_literal_scalar_catalog_t *catalog, const char *name,
    size_t length, const shell_flow_owner_set_t *enclosing_setup,
    uint8_t documents[SHELL_DEP_MAX_NODES]) {
  shell_flow_literal_scalar_binding_scoped(
      dep, flow, commands, schedule, catalog, name, length, enclosing_setup,
      documents, NULL, NULL, NULL, NULL, NULL, NULL);
}

void shell_flow_literal_scalar_origin_with_catalog(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule,
    const shell_flow_literal_scalar_catalog_t *catalog, const char *name,
    size_t length, uint8_t documents[SHELL_DEP_MAX_NODES]) {
  shell_flow_literal_scalar_origin_scoped(
      dep, flow, commands, schedule, catalog, name, length, NULL, documents);
}

/* A protected source read is a symbolic origin, not a byte-class token.
 * Equal literal assignments and opaque writes cannot establish it. Use the
 * same bounded name closure and raw-success transfers as reaching values. */
void shell_flow_scalar_copy_origin_with_catalog(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule,
    const shell_flow_literal_scalar_catalog_t *catalog, const char *name,
    size_t length, const char *protected_name, size_t protected_length,
    const shell_flow_owner_set_t *enclosing_setup,
    shell_flow_owner_set_t *out) {
  *out = (shell_flow_owner_set_t){0};
  if (!shell_flow_literal_scalar_catalog_has_target(catalog, name, length) ||
      !shell_flow_literal_scalar_catalog_has_copy_source(
          catalog, protected_name, protected_length))
    return;
  uint8_t saved[SHELL_FLOW_MAX_POINTS] = {0};
  uint16_t attributes[SHELL_FLOW_MAX_POINTS] = {0};
  flow_job_state_t state = {.saved = saved,
                            .attributes = attributes,
                            .name = name,
                            .length = length,
                            .literal_values = catalog->representatives,
                            .literal_writes = catalog->writes,
                            .literal_copies = catalog->copies,
                            .literal_catalog = catalog,
                            .protected_name = protected_name,
                            .protected_length = protected_length};
  uint8_t *histories = flow_prepare_job_copies(dep, flow, &state);
  flow_job_propagate(dep, flow, schedule, &state);
  free(histories);
  shell_flow_owner_set_t unproved = {0};
  unsigned invocation_end = commands->invocation_count;
  for (uint16_t j = 0; j < invocation_end + commands->async_launch_count; ++j) {
    uint16_t at = j < invocation_end
                      ? commands->invocation[j]
                      : commands->async_launch[j - invocation_end];
    if (j >= invocation_end &&
        !flow_scalar_launch_snapshot_admitted(dep, flow->points[at].owner,
                                              enclosing_setup))
      continue;
    uint8_t owner = flow->points[at].owner;
    const shell_dep_cmd_t *cmd = &dep->nodes[owner].cmd;
    if (saved[at] == FLOW_JOB_PROTECTED_ORIGIN_TOKEN &&
        !(attributes[at] & 1u) && !cmd->status_pipeline &&
        !(cmd->group_kinds & SHELL_GROUP_SUBSHELL))
      shell_flow_owner_insert(out, owner);
    else
      shell_flow_owner_insert(&unproved, owner);
  }
  uint16_t cursor = 0;
  for (uint16_t at; (at = flow_next_launch_cohort(dep, flow, &cursor)) !=
                    SHELL_FLOW_NO_POINT;) {
    if (!state.last[at])
      continue;
    bool proved =
        saved[at] == FLOW_JOB_PROTECTED_ORIGIN_TOKEN && !(attributes[at] & 1u);
    uint8_t member = flow->points[at].owner;
    for (uint8_t owner; (owner = flow_next_cohort_external(dep, &member)) !=
                        SHELL_FLOW_NO_OWNER;)
      if (flow_scalar_cohort_snapshot_admitted(&dep->nodes[owner].cmd))
        shell_flow_owner_insert(proved ? out : &unproved, owner);
  }
  for (size_t byte = 0; byte < sizeof out->bits; ++byte)
    out->bits[byte] &= (uint8_t)~unproved.bits[byte];
}

void shell_flow_literal_scalar_origin_index(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *flow,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, const char *name, size_t length,
    uint8_t documents[SHELL_DEP_MAX_NODES]) {
  shell_flow_literal_scalar_catalog_t catalog;
  shell_flow_literal_scalar_catalog_build(dep, flow, &catalog);
  shell_flow_literal_scalar_origin_with_catalog(
      dep, flow, commands, schedule, &catalog, name, length, documents);
  /* A graph-only caller cannot resolve a catalog-owned additional byte
   * class after the borrowed catalog is destroyed. Preserve the old
   * graph source contract; with-catalog clients can read the class. */
  for (uint8_t owner = 0; owner < dep->node_count; ++owner)
    if (documents[owner] >= dep->node_count)
      documents[owner] = SHELL_FLOW_NO_OWNER;
  shell_flow_literal_scalar_catalog_destroy(&catalog);
}

void shell_flow_saved_job_wait_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, const char *name, size_t length,
    shell_flow_last_job_wait_index_t *out) {
  uint8_t saved[SHELL_FLOW_MAX_POINTS] = {0};
  uint16_t attributes[SHELL_FLOW_MAX_POINTS] = {0};
  flow_job_state_t state = {
      .saved = saved, .attributes = attributes, .name = name, .length = length};
  uint8_t *histories = flow_prepare_job_copies(dep, graph, &state);
  flow_job_wait_index(dep, graph, commands, schedule, &state, out);
  free(histories);
}

bool shell_flow_saved_child_values(const shell_dep_graph_t *dep,
                                   const shell_flow_graph_t *graph,
                                   const shell_flow_command_index_t *commands,
                                   const shell_flow_schedule_t *schedule,
                                   const char *name, size_t length,
                                   uint8_t *owners) {
  memset(owners, SHELL_FLOW_NO_OWNER, graph->point_count);
  if (!schedule->acyclic || !flow_job_parent_covered(dep, graph, commands))
    return false;
  memset(owners, 0, graph->point_count);
  uint16_t attributes[SHELL_FLOW_MAX_POINTS] = {0};
  flow_job_state_t state = {.saved = owners,
                            .attributes = attributes,
                            .name = name,
                            .length = length};
  uint8_t *histories = flow_prepare_job_copies(dep, graph, &state);
  flow_job_propagate(dep, graph, schedule, &state);
  free(histories);
  for (uint16_t at = 0; at < graph->point_count; ++at)
    owners[at] = owners[at] && owners[at] != SHELL_FLOW_NO_OWNER
                     ? (uint8_t)(owners[at] - 1u)
                     : SHELL_FLOW_NO_OWNER;
  return true;
}

static SHELL_NONNULL(1, 2, 3, 4, 6, 7) void flow_wait_request_candidates(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, uint16_t invocation,
    const shell_dep_wait_result_request_t *request,
    shell_flow_wait_result_candidates_t *out,
    uint8_t (*captures)[SHELL_FLOW_MAX_POINTS]) {
  shell_flow_wait_result_candidates_t selected = {
      .request = *request,
      .owners = {SHELL_FLOW_NO_OWNER, SHELL_FLOW_NO_OWNER}};
  unsigned count =
      selected.request.last_pid ? 1u : selected.request.named_count;
  /* Cycles can reenter a source owner with a different process instance.
   * Keep the request but don't attach an exact instance to that owner. */
  if (count && schedule->acyclic &&
      flow_job_parent_covered(dep, graph, commands)) {
    for (unsigned i = 0; i < count; ++i) {
      uint8_t saved[SHELL_FLOW_MAX_POINTS] = {0};
      uint16_t attributes[SHELL_FLOW_MAX_POINTS] = {0};
      uint8_t *histories = NULL;
      flow_job_state_t state = {0};
      if (!selected.request.last_pid && selected.request.named[i].name) {
        const shell_dep_wait_scalar_t *candidate = &selected.request.named[i];
        state.attributes = attributes;
        state.saved = captures ? captures[i] : saved;
        state.name = candidate->name;
        state.length = candidate->length;
        histories = flow_prepare_job_copies(dep, graph, &state);
      }
      flow_job_propagate(dep, graph, schedule, &state);
      free(histories);
      if (captures && !state.saved)
        memcpy(captures[i], state.last, graph->point_count);
      uint8_t owner = (state.saved ? state.saved : state.last)[invocation];
      if (owner && owner != SHELL_FLOW_NO_OWNER) {
        selected.owners[i] = (uint8_t)(owner - 1u);
        if (owner == state.last[invocation])
          selected.latest_mask |= (uint8_t)(1u << i);
      }
    }
  }
  *out = selected;
}

static SHELL_NONNULL(1, 2, 3, 4, 6) bool flow_wait_result_candidates(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, uint16_t invocation,
    shell_flow_wait_result_candidates_t *out,
    uint8_t (*captures)[SHELL_FLOW_MAX_POINTS]) {
  shell_dep_wait_result_request_t request;
  if (!shell_dep_wait_parent_result_request(
          &dep->nodes[graph->points[invocation].owner].cmd, &request))
    return false;
  flow_wait_request_candidates(dep, graph, commands, schedule, invocation,
                               &request, out, captures);
  return true;
}

bool shell_flow_wait_pair_owners(const shell_dep_graph_t *dep,
                                 const shell_flow_graph_t *graph,
                                 const shell_flow_command_index_t *commands,
                                 const shell_flow_schedule_t *schedule,
                                 uint16_t invocation,
                                 shell_flow_wait_result_candidates_t *out,
                                 bool *next_job) {
  shell_dep_wait_result_request_t request;
  if (!shell_dep_wait_parent_pair_request(
          &dep->nodes[graph->points[invocation].owner].cmd, &request, next_job))
    return false;
  flow_wait_request_candidates(dep, graph, commands, schedule, invocation,
                               &request, out, NULL);
  return true;
}

bool shell_flow_wait_result_candidate_owners(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, uint16_t invocation,
    shell_flow_wait_result_candidates_t *out) {
  return flow_wait_result_candidates(dep, graph, commands, schedule, invocation,
                                     out, NULL);
}

bool shell_flow_wait_fresh_result_region(const shell_dep_graph_t *dep,
                                         const shell_flow_graph_t *graph,
                                         const shell_flow_schedule_t *schedule,
                                         uint16_t success,
                                         shell_flow_point_set_t *fresh) {
  *fresh = (shell_flow_point_set_t){0};
  if (!schedule->acyclic ||
      graph->points[success].kind != SHELL_FLOW_RETURN_SUCCESS)
    return false;
  shell_dep_wait_result_request_t request;
  if (!shell_dep_wait_parent_result_request(
          &dep->nodes[graph->points[success].owner].cmd, &request) ||
      (!request.last_pid && !request.named_count))
    return false;

  enum { STALE = 1u, FRESH = 2u };
  uint8_t facts[SHELL_FLOW_MAX_POINTS] = {[SHELL_FLOW_ENTRY_ID] = STALE};
  const char *name = request.result.name;
  size_t length = request.result.length;
  for (uint16_t i = 0; i < schedule->order.count; ++i) {
    uint16_t at = schedule->order.points[i];
    uint8_t before = facts[at], after = before;
    if (!before)
      continue;
    if (before == FRESH)
      shell_flow_point_insert(fresh, at);
    const shell_flow_point_t *point = &graph->points[at];
    if (at == success)
      after = FRESH;
    else if ((before & FRESH) &&
             flow_job_clobbers_scalar(dep, point, name, length))
      after = STALE;
    shell_flow_adjacency_t next = shell_flow_outgoing(graph, at);
    for (uint16_t e = 0; e < next.count; ++e)
      facts[next.points[e]] |= after;
  }
  return true;
}

static SHELL_NONNULL(3) bool flow_wait_same_scalar(
    const char *name, size_t length, const shell_dep_wait_scalar_t *role) {
  return name && role->name && length == role->length &&
         !memcmp(name, role->name, length);
}

static SHELL_NONNULL(1, 2) unsigned flow_wait_operand_candidates(
    const shell_flow_wait_result_candidates_t *candidates,
    uint8_t captures[2][SHELL_FLOW_MAX_POINTS], uint16_t at, const char *name,
    size_t length) {
  unsigned result = 0;
  unsigned count =
      candidates->request.last_pid ? 1u : candidates->request.named_count;
  for (unsigned k = 0; k < count; ++k) {
    const shell_dep_wait_scalar_t *role = &candidates->request.named[k];
    if (captures[k][at] == candidates->owners[k] + 1u &&
        ((!name && !role->name) || flow_wait_same_scalar(name, length, role)))
      result |= 1u << k;
  }
  return result;
}

enum { FLOW_WAIT_RESULT_ALIAS = 4u };

typedef struct {
  const char *name;
  size_t length;
  uint16_t at;
  uint8_t side;
} flow_wait_alias_use_t;

static int flow_wait_alias_order(const void *lhs, const void *rhs) {
  const flow_wait_alias_use_t *a = lhs, *b = rhs;
  if (a->length != b->length)
    return a->length < b->length ? -1 : 1;
  return memcmp(a->name, b->name, a->length);
}

/* Resolve additional comparison names through the same job transfer.
 * Group demand by name and retain just two candidate masks per predicate,
 * freeing each transitive copy history before the next name. A comparator
 * that never obtains a child capture cannot narrow a selection. */
static SHELL_NONNULL(1, 2, 3, 4, 5, 6) void flow_wait_predicate_aliases(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_schedule_t *schedule,
    const shell_flow_wait_result_candidates_t *candidates,
    uint8_t captures[2][SHELL_FLOW_MAX_POINTS],
    uint8_t aliases[2][SHELL_FLOW_MAX_POINTS], uint16_t success) {
  flow_wait_alias_use_t *uses = NULL;
  size_t count = 0u;
  unsigned roles =
      candidates->request.last_pid ? 1u : candidates->request.named_count;
  for (uint16_t at = 0; at < graph->point_count; ++at) {
    const shell_flow_point_t *point = &graph->points[at];
    if (point->kind != SHELL_FLOW_PREDICATE &&
        point->kind != SHELL_FLOW_RETURN_SUCCESS &&
        point->kind != SHELL_FLOW_RETURN_FAILURE)
      continue;
    if (point->owner >= dep->node_count ||
        dep->nodes[point->owner].type != SHELL_NODE_CMD)
      continue;
    shell_dep_scalar_comparison_t comparison;
    if (!shell_dep_scalar_string_comparison(&dep->nodes[point->owner].cmd,
                                            &comparison))
      continue;
    const char *name[2] = {comparison.left, comparison.right};
    size_t width[2] = {comparison.left_length, comparison.right_length};
    for (unsigned side = 0; side < 2u; ++side) {
      aliases[side][at] = (uint8_t)flow_wait_operand_candidates(
          candidates, captures, at, name[side], width[side]);
      if (!name[side] || flow_wait_same_scalar(name[side], width[side],
                                               &candidates->request.result))
        continue;
      bool original = false;
      for (unsigned k = 0; k < roles; ++k)
        original |= flow_wait_same_scalar(name[side], width[side],
                                          &candidates->request.named[k]);
      if (original)
        continue;
      if (!uses) {
        uses = calloc(2u * graph->point_count, sizeof *uses);
        if (!uses)
          return; /* Keep completed original-name masks only. */
      }
      uses[count++] =
          (flow_wait_alias_use_t){name[side], width[side], at, side};
    }
  }
  if (!count) {
    free(uses);
    return;
  }
  qsort(uses, count, sizeof *uses, flow_wait_alias_order);
  for (size_t first = 0; first < count;) {
    size_t end = first + 1u;
    while (end < count && !flow_wait_alias_order(&uses[first], &uses[end]))
      ++end;
    const char *name = uses[first].name;
    size_t length = uses[first].length;
    bool stored = false;
    for (uint16_t at = 0; at < graph->point_count && !stored; ++at)
      if (graph->points[at].kind == SHELL_FLOW_JOB_CAPTURE)
        stored =
            flow_job_capture_matches(dep, &graph->points[at], name, length);
    if (stored) {
      uint8_t saved[SHELL_FLOW_MAX_POINTS] = {0};
      uint16_t attributes[SHELL_FLOW_MAX_POINTS] = {0};
      flow_job_state_t state = {.saved = saved,
                                .attributes = attributes,
                                .name = name,
                                .length = length,
                                .result_seed = candidates->request.result,
                                .result_point = success};
      uint8_t *histories = flow_prepare_job_copies(dep, graph, &state);
      flow_job_propagate(dep, graph, schedule, &state);
      free(histories);
      for (size_t j = first; j < end; ++j) {
        if (saved[uses[j].at] == FLOW_JOB_WAIT_RESULT_TOKEN)
          aliases[uses[j].side][uses[j].at] |= FLOW_WAIT_RESULT_ALIAS;
        for (unsigned k = 0; k < roles; ++k)
          if (saved[uses[j].at] == candidates->owners[k] + 1u)
            aliases[uses[j].side][uses[j].at] |= (uint8_t)(1u << k);
      }
    }
    first = end;
  }
  free(uses);
}

bool shell_flow_wait_result_routes(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, uint16_t invocation,
    uint16_t success, shell_flow_wait_result_candidates_t *candidates,
    uint8_t *routes) {
  if (!schedule->acyclic ||
      graph->points[success].kind != SHELL_FLOW_RETURN_SUCCESS ||
      graph->points[success].owner != graph->points[invocation].owner)
    return false;
  uint8_t captures[2][SHELL_FLOW_MAX_POINTS] = {{0}};
  if (!flow_wait_result_candidates(dep, graph, commands, schedule, invocation,
                                   candidates, captures))
    return false;
  unsigned count =
      candidates->request.last_pid ? 1u : candidates->request.named_count;
  if (!count)
    return false;
  unsigned selected = (1u << count) - 1u;
  for (unsigned i = 0; i < count; ++i)
    if (candidates->owners[i] == SHELL_FLOW_NO_OWNER)
      return false;
  uint8_t aliases[2][SHELL_FLOW_MAX_POINTS] = {{0}};
  flow_wait_predicate_aliases(dep, graph, schedule, candidates, captures,
                              aliases, success);
  memset(routes, 0, graph->point_count * sizeof routes[0]);
  enum { MAY_ALIAS = 1u, DISTINCT = 2u };
  uint8_t distinct[SHELL_FLOW_MAX_POINTS] = {[SHELL_FLOW_ENTRY_ID] = MAY_ALIAS};
  routes[SHELL_FLOW_ENTRY_ID] = SHELL_FLOW_WAIT_UNQUALIFIED;
  for (uint16_t i = 0; i < schedule->order.count; ++i) {
    uint16_t at = schedule->order.points[i];
    unsigned before = routes[at];
    if (!before)
      continue;
    const shell_flow_point_t *point = &graph->points[at];
    unsigned after = at == success ? selected : before;
    const shell_dep_wait_scalar_t *result = &candidates->request.result;
    if (at != success && (before & selected) &&
        flow_job_clobbers_scalar(dep, point, result->name, result->length))
      after = SHELL_FLOW_WAIT_UNQUALIFIED;
    unsigned equal_candidates = 0;
    bool invert = false, guard = false;
    bool raw_comparison = point->kind == SHELL_FLOW_RETURN_SUCCESS ||
                          point->kind == SHELL_FLOW_RETURN_FAILURE;
    if ((point->kind == SHELL_FLOW_PREDICATE || raw_comparison) &&
        point->owner < dep->node_count &&
        dep->nodes[point->owner].type == SHELL_NODE_CMD) {
      const shell_dep_cmd_t *cmd = &dep->nodes[point->owner].cmd;
      shell_dep_scalar_comparison_t comparison;
      if (shell_dep_scalar_string_comparison(cmd, &comparison)) {
        unsigned left = aliases[0][at] & selected;
        unsigned right = aliases[1][at] & selected;
        guard = count == 2u && candidates->owners[0] != candidates->owners[1] &&
                (left | right) == selected && !(left & right);
        if (before & selected) {
          if ((aliases[0][at] & FLOW_WAIT_RESULT_ALIAS) ||
              flow_wait_same_scalar(comparison.left, comparison.left_length,
                                    result))
            equal_candidates = right;
          else if ((aliases[1][at] & FLOW_WAIT_RESULT_ALIAS) ||
                   flow_wait_same_scalar(comparison.right,
                                         comparison.right_length, result))
            equal_candidates = left;
        }
        /* Two separately captured spellings of the same single launch
         * denote the same number in this acyclic instance. */
        if (equal_candidates && count == 2u &&
            candidates->owners[0] == candidates->owners[1])
          equal_candidates = selected;
        invert = comparison.unequal ^
                 (!raw_comparison &&
                  (cmd->conditional_negated ^ cmd->pipeline_negated));
      }
    }
    for (uint8_t e = 0; e < point->successor_count; ++e) {
      unsigned edge = after, relation = distinct[at];
      if (guard || equal_candidates) {
        /* Ordinary test/[ raw returns precede command negation and cannot
         * be reached through setup failure. Conditional predicates use
         * their existing source-aware edge status mapping. */
        uint8_t status = raw_comparison
                             ? (point->kind == SHELL_FLOW_RETURN_SUCCESS
                                    ? SHELL_STATUS_SUCCESS
                                    : SHELL_STATUS_FAILURE)
                             : shell_flow_predicate_edge_status(point, e);
        uint8_t unequal = invert ? SHELL_STATUS_SUCCESS : SHELL_STATUS_FAILURE;
        if (status == unequal) {
          /* These are the two original, individually stable capture values
           * on this edge. Carry their inequality, not a global PID-uniqueness
           * assumption. A joined route still needs its own proof. */
          if (guard)
            relation = DISTINCT;
          edge &= ~equal_candidates;
        } else if (equal_candidates && relation == DISTINCT &&
                   status == (SHELL_STATUS_EITHER ^ unequal)) {
          edge &= ~(selected & ~equal_candidates);
        }
      }
      if (!edge)
        continue;
      uint16_t to = point->successor[e];
      routes[to] |= (uint8_t)edge;
      distinct[to] |= (uint8_t)relation;
    }
  }
  return true;
}

static SHELL_NONNULL(1, 2) uint8_t
    flow_editor_after(const shell_dep_graph_t *dep,
                      const shell_flow_point_t *point, uint8_t before) {
  if (!before || (point->kind != SHELL_FLOW_INVOKE &&
                  point->kind != SHELL_FLOW_RETURN_SUCCESS &&
                  point->kind != SHELL_FLOW_RETURN_FAILURE))
    return before;
  const shell_dep_cmd_t *cmd = &dep->nodes[point->owner].cmd;
  if (cmd->status_pipeline)
    return before;
  if (point->kind == SHELL_FLOW_INVOKE)
    return cmd->status_builtin_return ? before : SHELL_EDITOR_CONFIG_ALL;
  unsigned editor = cmd->status_editor_options;
  unsigned query = editor >> SHELL_EDITOR_QUERY_SHIFT;
  if (query) {
    unsigned passing = shell_editor_matching_configurations(query);
    return before &
           (point->kind == SHELL_FLOW_RETURN_SUCCESS ? passing : ~passing);
  }
  if (!editor)
    return before;
  unsigned on = editor & SHELL_EDITOR_OPTION_ALL;
  unsigned off = editor >> SHELL_EDITOR_DISABLE_SHIFT;
  unsigned after = 0;
  for (unsigned pending = before; pending; pending &= pending - 1u) {
    unsigned config = shell_ctz32(pending);
    after |= 1u << ((config | on) & ~off);
  }
  return after;
}

static SHELL_NONNULL(1, 2,
                     4) void flow_editor_step(const shell_dep_graph_t *dep,
                                              const shell_flow_graph_t *graph,
                                              uint16_t at, uint8_t *incoming,
                                              flow_scheduled_work_t *work) {
  const shell_flow_point_t *point = &graph->points[at];
  uint8_t after =
      point->kind == SHELL_FLOW_SCOPE_RESTORE && incoming[at]
          ? incoming[shell_flow_scope_entry_id(at, point->returning_status)]
          : flow_editor_after(dep, point, incoming[at]);
  if (work && point->kind == SHELL_FLOW_SCOPE_ENTRY)
    flow_scope_requeue(work, at,
                       incoming[at + SHELL_FLOW_SCOPE_SUCCESS_OFFSET] != 0,
                       incoming[at + SHELL_FLOW_SCOPE_FAILURE_OFFSET] != 0);
  shell_flow_adjacency_t next = shell_flow_outgoing(graph, at);
  for (uint16_t e = 0; e < next.count; ++e) {
    uint16_t to = next.points[e];
    uint8_t old = incoming[to];
    incoming[to] = old | after;
    if (work && old != incoming[to])
      flow_scheduled_queue(work, to);
  }
}

void shell_flow_editor_state_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule,
    shell_flow_editor_state_index_t *out) {
  uint8_t incoming[SHELL_FLOW_MAX_POINTS] = {0};
  incoming[SHELL_FLOW_ENTRY_ID] =
      shell_editor_matching_configurations(dep->entry_editor_options);
  if (schedule && schedule->acyclic) {
    const shell_flow_order_t *order = &schedule->order;
    for (uint16_t i = 0; i < order->count; ++i)
      flow_editor_step(dep, graph, order->points[i], incoming, NULL);
  } else {
    flow_scheduled_work_t work;
    flow_scheduled_work_start(&work, graph->point_count, SHELL_FLOW_ENTRY_ID,
                              schedule ? &schedule->components : NULL);
    for (uint16_t at; (at = flow_scheduled_next(&work)) != SHELL_FLOW_NO_POINT;)
      flow_editor_step(dep, graph, at, incoming, &work);
  }
  for (uint16_t j = 0; j < commands->invocation_count; ++j) {
    uint16_t at = commands->invocation[j];
    out->launch[graph->points[at].owner] = incoming[at];
  }
}

/* Zero is the unreachable lattice bottom; an all-ones word denotes an
 * unavailable cover. Otherwise two ten-bit slots hold biased exact masks. */
enum { UMASK_COVER_SHIFT = 10, UMASK_COVER_SLOT = (1u << 10) - 1u };
#define UMASK_COVER_UNKNOWN UINT32_MAX

static inline uint32_t umask_pack_exact(uint32_t value) {
  return value |
         ((SHELL_DEP_UMASK_BITS ^ value) << SHELL_DEP_UMASK_CLEAR_SHIFT);
}

static inline uint32_t umask_cover_exact(uint32_t bits) {
  return ((bits | (bits >> SHELL_DEP_UMASK_CLEAR_SHIFT)) &
          SHELL_DEP_UMASK_BITS) == SHELL_DEP_UMASK_BITS
             ? (bits & SHELL_DEP_UMASK_BITS) + 1u
             : UMASK_COVER_UNKNOWN;
}

static inline uint32_t umask_cover_insert(uint32_t cover, uint32_t value) {
  if (cover == UMASK_COVER_UNKNOWN || !value)
    return cover;
  uint32_t first = cover & UMASK_COVER_SLOT;
  uint32_t second = cover >> UMASK_COVER_SHIFT;
  if (!first)
    return value;
  if (first == value || second == value)
    return cover;
  if (second)
    return UMASK_COVER_UNKNOWN;
  return first < value ? first | (value << UMASK_COVER_SHIFT)
                       : value | (first << UMASK_COVER_SHIFT);
}

static inline uint32_t umask_cover_join(uint32_t a, uint32_t b) {
  if (a == UMASK_COVER_UNKNOWN || b == UMASK_COVER_UNKNOWN)
    return UMASK_COVER_UNKNOWN;
  return umask_cover_insert(umask_cover_insert(a, b & UMASK_COVER_SLOT),
                            b >> UMASK_COVER_SHIFT);
}

static inline SHELL_NONNULL(1, 2) uint32_t
    flow_umask_cover_after(const shell_dep_graph_t *dep,
                           const shell_flow_point_t *point, uint32_t before,
                           uint32_t after_bits) {
  uint32_t exact = umask_cover_exact(after_bits);
  if (exact != UMASK_COVER_UNKNOWN)
    return exact;
  if (before == UMASK_COVER_UNKNOWN) {
    uint32_t set = after_bits & SHELL_DEP_UMASK_BITS;
    uint32_t clear =
        (after_bits >> SHELL_DEP_UMASK_CLEAR_SHIFT) & SHELL_DEP_UMASK_BITS;
    uint32_t unknown = SHELL_DEP_UMASK_BITS ^ (set | clear);
    /* A transfer can discard every ambiguous bit but one after a widened
     * join. Enumerate the resulting two-mask superset, not the old paths.
     * Later copies must transform these masks together: two copies of the
     * remaining bit are correlated, not independent unknowns. */
    return unknown && !(unknown & (unknown - 1u))
               ? umask_cover_insert(set + 1u, (set | unknown) + 1u)
               : UMASK_COVER_UNKNOWN;
  }
  uint32_t first = before & UMASK_COVER_SLOT;
  uint32_t second = before >> UMASK_COVER_SHIFT;
  if (!first)
    return UMASK_COVER_UNKNOWN;
  first = umask_cover_exact(
      flow_umask_after(dep, point, umask_pack_exact(first - 1u)));
  if (!second)
    return first;
  second = umask_cover_exact(
      flow_umask_after(dep, point, umask_pack_exact(second - 1u)));
  return second == UMASK_COVER_UNKNOWN ? second
                                       : umask_cover_insert(first, second);
}

static inline SHELL_NONNULL(1, 2, 4) void flow_umask_step(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph, uint16_t at,
    uint32_t *incoming, uint32_t *cover, flow_scheduled_work_t *work) {
  const shell_flow_point_t *point = &graph->points[at];
  bool restore = point->kind == SHELL_FLOW_SCOPE_RESTORE;
  uint16_t from =
      restore ? shell_flow_scope_entry_id(at, point->returning_status) : at;
  uint32_t after =
      restore ? incoming[from] : flow_umask_after(dep, point, incoming[from]);
  uint32_t after_cover =
      !cover    ? 0
      : restore ? cover[from]
                : flow_umask_cover_after(dep, point, cover[from], after);
  if (work && point->kind == SHELL_FLOW_SCOPE_ENTRY)
    flow_scope_requeue(
        work, at, incoming[at + SHELL_FLOW_SCOPE_SUCCESS_OFFSET] != UINT32_MAX,
        incoming[at + SHELL_FLOW_SCOPE_FAILURE_OFFSET] != UINT32_MAX);
  shell_flow_adjacency_t next = shell_flow_outgoing(graph, at);
  for (uint16_t e = 0; e < next.count; ++e) {
    uint16_t to = next.points[e];
    uint32_t prior = incoming[to];
    incoming[to] = prior & after;
    bool changed = incoming[to] != prior;
    if (cover) {
      uint32_t joined = umask_cover_join(cover[to], after_cover);
      changed |= joined != cover[to];
      cover[to] = joined;
    }
    if (work && changed)
      flow_scheduled_queue(work, to);
  }
}

static shell_flow_umask_bits_t flow_umask_bits(uint32_t value) {
  return (shell_flow_umask_bits_t){
      (uint16_t)value, (uint16_t)(value >> SHELL_DEP_UMASK_CLEAR_SHIFT)};
}

static shell_flow_umask_cover_t flow_umask_cover(uint32_t value) {
  return value == UMASK_COVER_UNKNOWN
             ? (shell_flow_umask_cover_t){0}
             : (shell_flow_umask_cover_t){value & UMASK_COVER_SLOT,
                                          value >> UMASK_COVER_SHIFT};
}

/* Both phases read the same point-state plane. NULL is the constant
 * unknown-entry solution when no reachable transition can add a guarantee. */
static SHELL_NONNULL(1, 2, 5) void flow_umask_project(
    const shell_flow_graph_t *graph, const uint16_t *points, uint16_t count,
    const uint32_t *incoming, shell_flow_umask_bits_t *owners) {
  for (uint16_t j = 0; j < count; ++j) {
    uint16_t id = points[j];
    uint32_t value = incoming ? incoming[id] : 0;
    owners[graph->points[id].owner] = flow_umask_bits(value);
  }
}

static SHELL_NONNULL(1, 2, 5) void flow_umask_cover_project(
    const shell_flow_graph_t *graph, const uint16_t *points, uint16_t count,
    const uint32_t *cover, shell_flow_umask_cover_t *owners) {
  for (uint16_t j = 0; j < count; ++j) {
    uint16_t id = points[j];
    uint32_t value = cover ? cover[id] : UMASK_COVER_UNKNOWN;
    owners[graph->points[id].owner] = flow_umask_cover(value);
  }
}

static SHELL_NONNULL(1, 2, 3, 6) void flow_umask_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands, const shell_flow_order_t *order,
    const shell_flow_components_t *components, shell_flow_umask_index_t *out,
    shell_flow_umask_setup_index_t *setup, uint32_t *cover,
    shell_flow_umask_cover_index_t *covers,
    const shell_flow_point_set_t *cohort_reached) {
  if (cohort_reached) {
    memset(out->launch, 0, dep->node_count * sizeof(*out->launch));
    if (covers)
      memset(covers->launch, 0, dep->node_count * sizeof(*covers->launch));
  }
  if (!dep->entry_umask) {
    /* Unknown entry cannot gain bits through an unchanged or opaque
     * transition, a certified identity, or a copy without any constants. */
    uint16_t j = 0;
    for (; j < commands->invocation_count; ++j) {
      uint8_t owner = graph->points[commands->invocation[j]].owner;
      uint32_t transfer = dep->nodes[owner].cmd.status_umask &
                          ~((uint32_t)SHELL_DEP_UMASK_REPORT);
      /* In a copy selector, only FORCE_SET/CLEAR have the third bit set.
       * The leading format bit is outside this nine-selector mask. */
      if (transfer & SHELL_DEP_UMASK_COPY) {
        if (transfer & UINT32_C(0444444444))
          break;
      } else if (transfer > SHELL_DEP_UMASK_TRANSFER) {
        break;
      }
    }
    if (j == commands->invocation_count) {
      flow_umask_project(graph, commands->invocation,
                         commands->invocation_count, NULL, out->launch);
      if (setup)
        flow_umask_project(graph, commands->setup, commands->setup_count, NULL,
                           setup->setup);
      if (covers) {
        flow_umask_cover_project(graph, commands->invocation,
                                 commands->invocation_count, NULL,
                                 covers->launch);
        if (setup)
          flow_umask_cover_project(graph, commands->setup,
                                   commands->setup_count, NULL, covers->setup);
      }
      return;
    }
  }

  uint32_t incoming[SHELL_FLOW_MAX_POINTS];
  /* All ones represents no incoming route, not a possible actual mask.
   * After first arrival, each packed guarantee can only be removed. */
  memset(incoming, 0xff, graph->point_count * sizeof(*incoming));
  incoming[SHELL_FLOW_ENTRY_ID] =
      dep->entry_umask ? umask_pack_exact(dep->entry_umask - 1u) : 0u;
  if (cover) {
    memset(cover, 0, graph->point_count * sizeof(*cover));
    cover[SHELL_FLOW_ENTRY_ID] =
        dep->entry_umask ? dep->entry_umask : UMASK_COVER_UNKNOWN;
  }
  if (order) {
    for (uint16_t i = 0; i < order->count; ++i)
      flow_umask_step(dep, graph, order->points[i], incoming, cover, NULL);
  } else {
    flow_scheduled_work_t work;
    flow_scheduled_work_start(&work, graph->point_count, SHELL_FLOW_ENTRY_ID,
                              components);
    uint16_t at;
    while ((at = flow_scheduled_next(&work)) != SHELL_FLOW_NO_POINT)
      flow_umask_step(dep, graph, at, incoming, cover, &work);
  }
  flow_umask_project(graph, commands->invocation, commands->invocation_count,
                     incoming, out->launch);
  if (setup)
    flow_umask_project(graph, commands->setup, commands->setup_count, incoming,
                       setup->setup);
  if (covers) {
    flow_umask_cover_project(graph, commands->invocation,
                             commands->invocation_count, cover, covers->launch);
    if (setup)
      flow_umask_cover_project(graph, commands->setup, commands->setup_count,
                               cover, covers->setup);
  }
  if (cohort_reached) {
    flow_umask_project(graph, commands->async_launch,
                       commands->async_launch_count, incoming, out->launch);
    if (covers)
      flow_umask_cover_project(graph, commands->async_launch,
                               commands->async_launch_count, cover,
                               covers->launch);
    uint16_t cursor = 0;
    for (uint16_t at; (at = flow_next_launch_cohort(dep, graph, &cursor)) !=
                      SHELL_FLOW_NO_POINT;) {
      if (!shell_flow_point_contains(cohort_reached, at) ||
          incoming[at] == UINT32_MAX)
        continue;
      shell_flow_umask_bits_t bits = flow_umask_bits(incoming[at]);
      shell_flow_umask_cover_t finite =
          cover ? flow_umask_cover(cover[at]) : (shell_flow_umask_cover_t){0};
      uint8_t member = graph->points[at].owner;
      for (uint8_t owner; (owner = flow_next_cohort_external(dep, &member)) !=
                          SHELL_FLOW_NO_OWNER;) {
        out->launch[owner] = bits;
        if (covers)
          covers->launch[owner] = finite;
      }
    }
  }
}

void shell_flow_umask_index_build(const shell_dep_graph_t *dep,
                                  const shell_flow_graph_t *graph,
                                  const shell_flow_command_index_t *commands,
                                  const shell_flow_order_t *order,
                                  shell_flow_umask_index_t *out,
                                  shell_flow_umask_setup_index_t *setup) {
  flow_umask_index_build(dep, graph, commands, order, NULL, out, setup, NULL,
                         NULL, NULL);
}

void shell_flow_umask_index_build_scheduled(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, shell_flow_umask_index_t *out,
    shell_flow_umask_setup_index_t *setup) {
  flow_umask_index_build(
      dep, graph, commands,
      schedule && schedule->acyclic ? &schedule->order : NULL,
      schedule && !schedule->acyclic ? &schedule->components : NULL, out, setup,
      NULL, NULL, NULL);
}

void shell_flow_umask_index_build_covered(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, shell_flow_umask_index_t *out,
    shell_flow_umask_setup_index_t *setup,
    shell_flow_umask_cover_index_t *covers) {
  uint32_t cover[SHELL_FLOW_MAX_POINTS];
  flow_umask_index_build(
      dep, graph, commands,
      schedule && schedule->acyclic ? &schedule->order : NULL,
      schedule && !schedule->acyclic ? &schedule->components : NULL, out, setup,
      cover, covers, NULL);
}

void shell_flow_umask_index_build_launches(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule,
    const shell_flow_point_set_t *cohort_reached, shell_flow_umask_index_t *out,
    shell_flow_umask_cover_index_t *covers) {
  const shell_flow_order_t *order = schedule->acyclic ? &schedule->order : NULL;
  const shell_flow_components_t *components =
      schedule->acyclic ? NULL : &schedule->components;
  if (covers) {
    uint32_t cover[SHELL_FLOW_MAX_POINTS];
    flow_umask_index_build(dep, graph, commands, order, components, out, NULL,
                           cover, covers, cohort_reached);
  } else
    flow_umask_index_build(dep, graph, commands, order, components, out, NULL,
                           NULL, NULL, cohort_reached);
}

/* Keep the hard cap with the same scope and route state as the soft
 * range. Only the soft lane is materialized in a launch or setup index. */
typedef struct {
  shell_flow_soft_limit_range_t soft, hard;
  uint8_t relation;
  shell_flow_resource_limit_range_t headroom;
} flow_resource_bounds_t;

/* Owner-facing numerical ranges do not pay for comparison state.
 * Keep optional two-bit point slots beside, not inside, their lanes. */
typedef struct {
  shell_flow_soft_limit_range_t soft, hard;
} flow_resource_lanes_t;

static inline unsigned flow_resource_relation_at(const uint8_t *packed,
                                                 uint16_t at) {
  return packed ? (packed[at / 4u] >> (2u * (at % 4u))) & 3u : 0;
}

static inline SHELL_NONNULL(1) void flow_resource_store_relation(
    uint8_t *packed, uint16_t at, unsigned value) {
  unsigned shift = 2u * (at % 4u);
  packed[at / 4u] = (packed[at / 4u] & ~(3u << shift)) | (value << shift);
}

/* No encoded resource value is zero. Keep the join identity internally
 * distinct from public zero-initialized, unreachable owner ranges. */
static const flow_resource_bounds_t flow_resource_bottom = {
    .soft = {UINT32_MAX, 0},
    .hard = {UINT32_MAX, 0},
    .headroom = {UINT32_MAX, 0}};
static const shell_flow_resource_limit_range_t flow_headroom_unknown = {
    1u, UINT32_MAX};
static const shell_flow_resource_limit_range_t flow_headroom_zero = {1u, 1u};

/* Derive a gap only at an endpoint-changing transfer. A join must join
 * the incoming gap ranges instead of subtracting its widened endpoints. */
static inline flow_resource_bounds_t
flow_resource_describe(shell_flow_soft_limit_range_t soft,
                       shell_flow_soft_limit_range_t hard, uint8_t relation,
                       bool track_headroom) {
  shell_flow_resource_limit_range_t gap = flow_headroom_zero;
  if (!track_headroom)
    gap = (shell_flow_resource_limit_range_t){0};
  else if (relation != SHELL_FLOW_RESOURCE_AT_HARD &&
           soft.lower != UINT32_MAX) {
    if (hard.lower == UINT32_MAX &&
        (soft.upper != UINT32_MAX ||
         relation == SHELL_FLOW_RESOURCE_BELOW_HARD))
      gap.lower = UINT32_MAX;
    else if (hard.lower != UINT32_MAX && hard.lower > soft.upper)
      gap.lower = hard.lower - soft.upper + 1u;
    else if (relation == SHELL_FLOW_RESOURCE_BELOW_HARD)
      gap.lower = 2u;
    gap.upper = hard.upper == UINT32_MAX  ? UINT32_MAX
                : hard.upper > soft.lower ? hard.upper - soft.lower + 1u
                                          : 1u;
  }
  return (flow_resource_bounds_t){
      .soft = soft, .hard = hard, .relation = relation, .headroom = gap};
}

static inline flow_resource_bounds_t
flow_resource_ranges(shell_flow_soft_limit_range_t soft,
                     shell_flow_soft_limit_range_t hard, bool track_headroom) {
  uint8_t relation = SHELL_FLOW_RESOURCE_RELATION_EITHER;
  if (soft.upper < hard.lower)
    relation = SHELL_FLOW_RESOURCE_BELOW_HARD;
  else if (soft.lower >= hard.upper)
    relation = SHELL_FLOW_RESOURCE_AT_HARD;
  return flow_resource_describe(soft, hard, relation, track_headroom);
}

static inline flow_resource_bounds_t flow_limit_apply(
    flow_resource_bounds_t before, shell_dep_soft_limit_transfer_t effect,
    shell_flow_soft_limit_resource_t resource, uint32_t minimum_opaque_amount) {
  shell_flow_soft_limit_range_t amount =
      effect.value == SHELL_DEP_SOFT_LIMIT_UNKNOWN && !effect.unlimited
          ? (shell_flow_soft_limit_range_t){minimum_opaque_amount, UINT32_MAX}
          : (shell_flow_soft_limit_range_t){effect.value, effect.value};
  if (effect.writes_hard)
    before.hard = effect.hard_from_soft ? before.soft : amount;
  if (effect.raises_soft || effect.caps_soft) {
    if (effect.raises_soft && before.soft.lower < before.hard.lower)
      before.soft.lower = before.hard.lower;
    if (effect.raises_soft || before.soft.upper > before.hard.upper)
      before.soft.upper = before.hard.upper;
    /* We do not prune impossible successful return edges here. */
    if (before.soft.lower > before.soft.upper)
      before.soft.lower = 1;
    /* Even an opaque successful hard-only request had to keep the
     * lower bound implied by its untouched soft limit. */
    if (before.hard.lower < before.soft.lower)
      before.hard.lower = before.soft.lower;
    return effect.hard_from_soft ||
                   (effect.raises_soft &&
                    shell_dep_resource_ordered_counts(resource))
               ? flow_resource_describe(before.soft, before.hard,
                                        SHELL_FLOW_RESOURCE_AT_HARD,
                                        before.headroom.upper != 0u)
               : flow_resource_ranges(before.soft, before.hard,
                                      before.headroom.upper != 0u);
  }
  before.soft = amount;
  /* A soft-only write cannot exceed the retained hard ceiling, even
   * when its amount is opaque. If the recorded exact amount contradicts
   * that ceiling, keep the already modeled edge conservative instead of
   * changing reachability from this per-resource query. */
  if (!effect.writes_hard && shell_dep_resource_tracks_hard(resource)) {
    if (before.hard.upper < amount.lower)
      before.hard.upper = UINT32_MAX;
    if (before.soft.upper > before.hard.upper)
      before.soft.upper = before.hard.upper;
    if (before.hard.lower < amount.lower)
      before.hard.lower = amount.lower;
  }
  return effect.writes_hard
             ? flow_resource_describe(before.soft, before.hard,
                                      SHELL_FLOW_RESOURCE_AT_HARD,
                                      before.headroom.upper != 0u)
             : flow_resource_ranges(before.soft, before.hard,
                                    before.headroom.upper != 0u);
}

static inline shell_flow_soft_limit_range_t
flow_limit_join(shell_flow_soft_limit_range_t a,
                shell_flow_soft_limit_range_t b) {
  return (shell_flow_soft_limit_range_t){a.lower < b.lower ? a.lower : b.lower,
                                         a.upper > b.upper ? a.upper : b.upper};
}

static inline SHELL_NONNULL(1, 2) flow_resource_bounds_t
    flow_soft_limit_after(const shell_dep_graph_t *dep,
                          const shell_flow_point_t *point,
                          flow_resource_bounds_t before,
                          shell_flow_soft_limit_resource_t resource) {
  shell_flow_point_kind_t phase = point->kind;
  if (!before.soft.upper ||
      (phase != SHELL_FLOW_INVOKE && phase != SHELL_FLOW_RETURN_SUCCESS &&
       phase != SHELL_FLOW_RETURN_FAILURE))
    return before;
  shell_dep_soft_limit_transfer_t retained =
      dep->nodes[point->owner].cmd.status_soft_limit;
  shell_dep_soft_limit_transfer_t effect =
      shell_dep_soft_limit_for_resource(retained, resource);
  if (!effect.value)
    return before;
  bool pair = retained.resource == SHELL_DEP_SOFT_LIMIT_PAIR;
  bool saturated = pair && effect.value == SHELL_DEP_SOFT_LIMIT_UNKNOWN &&
                   !effect.raises_soft && !effect.hard_from_soft &&
                   !effect.unlimited;
  uint32_t opaque_minimum = saturated ? SHELL_DEP_RESOURCE_PAIR_AMOUNT_MAX : 1u;
  /* A complete pair attempts each resource only once. Failure may leave
   * an applied write, but a one-sided request cannot cross the untouched
   * endpoint. Saturation retains only a lower bound, never an exact cap. */
  if (pair && (saturated || effect.value != SHELL_DEP_SOFT_LIMIT_UNKNOWN) &&
      phase == SHELL_FLOW_RETURN_FAILURE &&
      ((!effect.writes_hard &&
        (saturated ? opaque_minimum : effect.value) > before.hard.upper) ||
       (effect.caps_soft && !saturated && effect.value < before.soft.lower)))
    return before;
  /* An opaque invocation can write on failure. Invalidate its possible
   * write footprint at invocation, but do not invalidate on failed setup. */
  if (effect.resource == SHELL_FLOW_SOFT_LIMIT_COUNT) {
    if (phase != SHELL_FLOW_INVOKE ||
        !(effect.value & (UINT32_C(1) << resource)))
      return before;
    if (effect.soft_only_footprint && shell_dep_resource_tracks_hard(resource))
      return flow_resource_ranges(
          (shell_flow_soft_limit_range_t){1, before.hard.upper}, before.hard,
          before.headroom.upper != 0u);
    const shell_flow_soft_limit_range_t unknown = {1, UINT32_MAX};
    return flow_resource_ranges(unknown, unknown, before.headroom.upper != 0u);
  }
  if (effect.resource != resource || phase == SHELL_FLOW_INVOKE ||
      (phase == SHELL_FLOW_RETURN_FAILURE && !effect.may_write_on_failure))
    return before;
  bool ordered = shell_dep_resource_ordered_counts(resource);
  bool large_extreme =
      ordered && effect.opaque_prefix_on_failure && !effect.cpu_queue_extreme;
  uint32_t queue_floor =
      large_extreme ? (uint32_t)UINT16_MAX + 1u : effect.cpu_queue_extreme;
  /* A finite one-sided ordered count cannot cross its untouched
   * counterpart. Complete queues can prove an impossible success from
   * an interior request even if their final amount would be admissible. */
  if (phase == SHELL_FLOW_RETURN_SUCCESS && saturated && !effect.writes_hard &&
      opaque_minimum > before.hard.upper)
    return flow_resource_bottom;
  if (phase == SHELL_FLOW_RETURN_SUCCESS && ordered && !effect.unlimited &&
      effect.value != SHELL_DEP_SOFT_LIMIT_UNKNOWN) {
    /* The final exact value is still a bound on the extremum. A
     * saturated maximum is a lower bound; a saturated minimum is
     * not the upper bound needed to disprove a hard-only success. */
    uint32_t minimum_upper =
        effect.cpu_queue_extreme ? effect.cpu_queue_extreme : effect.value;
    uint32_t maximum_lower =
        queue_floor > effect.value ? queue_floor : effect.value;
    if ((!effect.writes_hard && maximum_lower > before.hard.upper) ||
        (effect.caps_soft && minimum_upper < before.soft.lower))
      return flow_resource_bottom;
  }
  if (phase == SHELL_FLOW_RETURN_FAILURE && effect.opaque_prefix_on_failure) {
    /* A failed report or setter may follow any successful prefix. Join
     * with the unchanged lane too: a first failure need not write. The
     * queue's published extremum bounds this union without replaying it. */
    uint32_t extreme = effect.cpu_queue_extreme;
    if (effect.caps_soft) {
      uint32_t floor =
          queue_floor < before.hard.lower ? queue_floor : before.hard.lower;
      if (floor < before.soft.lower)
        floor = before.soft.lower;
      return flow_resource_ranges(
          before.soft, (shell_flow_soft_limit_range_t){floor, UINT32_MAX},
          before.headroom.upper != 0u);
    }
    const shell_flow_soft_limit_range_t unknown = {1, UINT32_MAX};
    if (effect.writes_hard) {
      if (!ordered)
        return flow_resource_ranges(unknown, unknown,
                                    before.headroom.upper != 0u);
      /* Each committed joint request writes the same amount to both
       * endpoints. Failure may leave the incoming (possibly unequal)
       * pair, so keep its comparison as well as equality. */
      uint32_t upper = extreme ? extreme : UINT32_MAX;
      const shell_flow_soft_limit_range_t possible_write = {1, upper};
      return (flow_resource_bounds_t){
          .soft = flow_limit_join(before.soft, possible_write),
          .hard = flow_limit_join(before.hard, possible_write),
          .relation = before.relation | SHELL_FLOW_RESOURCE_AT_HARD,
          .headroom = flow_limit_join(before.headroom, flow_headroom_zero)};
    }
    uint32_t ceiling = before.hard.upper;
    if (extreme && extreme < ceiling)
      ceiling = extreme > before.soft.upper ? extreme : before.soft.upper;
    return flow_resource_ranges((shell_flow_soft_limit_range_t){1, ceiling},
                                before.hard, before.headroom.upper != 0u);
  }
  flow_resource_bounds_t after =
      flow_limit_apply(before, effect, resource, opaque_minimum);
  if (phase == SHELL_FLOW_RETURN_FAILURE)
    return (flow_resource_bounds_t){
        .soft = flow_limit_join(after.soft, before.soft),
        .hard = flow_limit_join(after.hard, before.hard),
        .relation = after.relation | before.relation,
        .headroom = flow_limit_join(after.headroom, before.headroom)};
  return after;
}

static inline SHELL_NONNULL(1, 2, 4) void flow_soft_limit_step(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph, uint16_t at,
    flow_resource_lanes_t *incoming, uint8_t *relations,
    shell_flow_resource_limit_range_t *headroom, flow_scheduled_work_t *work,
    shell_flow_soft_limit_resource_t resource) {
  const shell_flow_point_t *point = &graph->points[at];
  if (!incoming[at].soft.upper)
    return;
  bool restore = point->kind == SHELL_FLOW_SCOPE_RESTORE;
  uint16_t from =
      restore ? shell_flow_scope_entry_id(at, point->returning_status) : at;
  flow_resource_bounds_t state = {
      .soft = incoming[from].soft,
      .hard = incoming[from].hard,
      .relation = flow_resource_relation_at(relations, from),
      .headroom =
          headroom ? headroom[from] : (shell_flow_resource_limit_range_t){0}};
  flow_resource_bounds_t after =
      restore ? state : flow_soft_limit_after(dep, point, state, resource);
  if (work && point->kind == SHELL_FLOW_SCOPE_ENTRY)
    flow_scope_requeue(
        work, at,
        incoming[at + SHELL_FLOW_SCOPE_SUCCESS_OFFSET].soft.upper != 0,
        incoming[at + SHELL_FLOW_SCOPE_FAILURE_OFFSET].soft.upper != 0);
  shell_flow_adjacency_t next = shell_flow_outgoing(graph, at);
  for (uint16_t e = 0; e < next.count; ++e) {
    uint16_t to = next.points[e];
    flow_resource_lanes_t prior = incoming[to];
    flow_resource_lanes_t joined = {flow_limit_join(after.soft, prior.soft),
                                    flow_limit_join(after.hard, prior.hard)};
    bool changed = joined.soft.lower != prior.soft.lower ||
                   joined.soft.upper != prior.soft.upper ||
                   joined.hard.lower != prior.hard.lower ||
                   joined.hard.upper != prior.hard.upper;
    if (relations) {
      unsigned previous = flow_resource_relation_at(relations, to);
      unsigned merged = previous | after.relation;
      if (merged != previous) {
        flow_resource_store_relation(relations, to, merged);
        changed = true;
      }
    }
    if (headroom) {
      shell_flow_resource_limit_range_t prior_gap = headroom[to];
      shell_flow_resource_limit_range_t gap =
          flow_limit_join(after.headroom, prior_gap);
      if (gap.lower != prior_gap.lower || gap.upper != prior_gap.upper) {
        headroom[to] = gap;
        changed = true;
      }
    }
    if (changed) {
      incoming[to] = joined;
      if (work)
        flow_scheduled_queue(work, to);
    }
  }
}

/* Only hard limits whose transfer backend tracks them can supply an
 * inherited ceiling. That ceiling also bounds soft at entry. */
static inline flow_resource_bounds_t
flow_limit_entry(const shell_dep_entry_resource_limits_t *entry,
                 shell_flow_soft_limit_resource_t resource,
                 bool track_headroom) {
  const shell_flow_resource_limit_range_t unknown = {
      1, SHELL_DEP_SOFT_LIMIT_UNKNOWN};
  flow_resource_bounds_t bounds = {.soft = unknown, .hard = unknown};
  if (entry) {
    if (entry->soft_upper[resource])
      bounds.soft.upper = entry->soft_upper[resource];
    if (entry->soft_lower[resource])
      bounds.soft.lower = entry->soft_lower[resource];
    if (shell_dep_resource_tracks_hard(resource)) {
      if (entry->hard_upper[resource])
        bounds.hard.upper = entry->hard_upper[resource];
      if (entry->hard_lower[resource])
        bounds.hard.lower = entry->hard_lower[resource];
      if (bounds.soft.upper > bounds.hard.upper)
        bounds.soft.upper = bounds.hard.upper;
      if (bounds.hard.lower < bounds.soft.lower)
        bounds.hard.lower = bounds.soft.lower;
    }
  }
  return flow_resource_ranges(bounds.soft, bounds.hard, track_headroom);
}

_Static_assert(SHELL_FLOW_SOFT_LIMIT_COUNT <= 32, "resource seed mask");

uint32_t
shell_flow_soft_limit_seed_mask(const shell_dep_graph_t *dep,
                                const shell_flow_graph_t *graph,
                                const shell_flow_command_index_t *commands) {
  uint32_t seeds = 0;
  if (dep->entry_resource_limits)
    for (unsigned i = 0; i < SHELL_FLOW_SOFT_LIMIT_COUNT; ++i) {
      flow_resource_bounds_t bounds =
          flow_limit_entry(dep->entry_resource_limits, i, false);
      if (bounds.soft.upper != SHELL_DEP_SOFT_LIMIT_UNKNOWN ||
          bounds.soft.lower > 1u || bounds.hard.lower > 1u)
        seeds |= UINT32_C(1) << i;
    }
  for (uint16_t i = 0; i < commands->success_count; ++i) {
    uint8_t owner = graph->points[commands->success[i]].owner;
    shell_dep_soft_limit_transfer_t effect =
        dep->nodes[owner].cmd.status_soft_limit;
    if (effect.resource == SHELL_DEP_SOFT_LIMIT_PAIR)
      seeds |= (UINT32_C(1) << SHELL_FLOW_SOFT_LIMIT_CPU) |
               (UINT32_C(1) << SHELL_FLOW_SOFT_LIMIT_NOFILE);
    else if (shell_dep_soft_limit_exact(effect) || effect.caps_soft)
      seeds |= UINT32_C(1) << effect.resource;
  }
  return seeds;
}

static SHELL_NONNULL(1) void flow_resource_publish_launch(
    const shell_flow_resource_limit_outputs_t *outputs, uint8_t owner,
    flow_resource_bounds_t range) {
  if (outputs->soft_launch)
    outputs->soft_launch[owner] = range.soft;
  if (outputs->hard_launch)
    outputs->hard_launch[owner] = range.hard;
  if (outputs->relation_launch)
    outputs->relation_launch[owner] = range.relation;
  if (outputs->headroom_launch)
    outputs->headroom_launch[owner] = range.headroom;
}

static flow_resource_bounds_t
flow_resource_launch_at(uint16_t at, const flow_resource_lanes_t *incoming,
                        const uint8_t *relations,
                        const shell_flow_resource_limit_range_t *headroom,
                        bool tracks_hard) {
  const shell_flow_resource_limit_range_t unknown = {
      1, SHELL_DEP_SOFT_LIMIT_UNKNOWN};
  return (flow_resource_bounds_t){
      .soft = incoming ? incoming[at].soft : unknown,
      .hard = incoming ? incoming[at].hard : unknown,
      .headroom = headroom ? headroom[at] : flow_headroom_unknown,
      .relation = incoming && tracks_hard && relations
                      ? flow_resource_relation_at(relations, at)
                      : SHELL_FLOW_RESOURCE_RELATION_EITHER,
  };
}

/* Possible children inherit the incoming parent state at their launch.
 * Neither a cohort member nor an async child gains setup/return phases. */
static SHELL_NONNULL(1, 2, 3, 4) void flow_resource_publish_possible_launches(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_resource_limit_outputs_t *outputs,
    const flow_resource_lanes_t *incoming, const uint8_t *relations,
    const shell_flow_resource_limit_range_t *headroom, bool tracks_hard) {
  if (!(outputs->soft_launch || outputs->hard_launch ||
        outputs->relation_launch || outputs->headroom_launch))
    return;
  if (outputs->include_async_launch)
    for (uint16_t j = 0; j < commands->async_launch_count; ++j) {
      uint16_t at = commands->async_launch[j];
      if (!incoming || incoming[at].soft.upper)
        flow_resource_publish_launch(
            outputs, graph->points[at].owner,
            flow_resource_launch_at(at, incoming, relations, headroom,
                                    tracks_hard));
    }
  if (!outputs->launch_cohort_reached)
    return;
  uint16_t cursor = 0;
  for (uint16_t at; (at = flow_next_launch_cohort(dep, graph, &cursor)) !=
                    SHELL_FLOW_NO_POINT;) {
    if (!shell_flow_point_contains(outputs->launch_cohort_reached, at) ||
        (incoming && !incoming[at].soft.upper))
      continue;
    flow_resource_bounds_t range =
        flow_resource_launch_at(at, incoming, relations, headroom, tracks_hard);
    uint8_t member = graph->points[at].owner;
    for (uint8_t owner; (owner = flow_next_cohort_external(dep, &member)) !=
                        SHELL_FLOW_NO_OWNER;)
      flow_resource_publish_launch(outputs, owner, range);
  }
}

static SHELL_NONNULL(1, 2, 3, 4, 7) void flow_resource_limit_project(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, uint32_t seeds,
    shell_flow_soft_limit_resource_t resource,
    const shell_flow_resource_limit_outputs_t *outputs, uint8_t *relations,
    shell_flow_resource_limit_range_t *headroom) {
  shell_flow_resource_limit_range_t *soft_launch = outputs->soft_launch;
  shell_flow_resource_limit_range_t *hard_launch = outputs->hard_launch;
  shell_flow_resource_limit_range_t *soft_setup = outputs->soft_setup;
  shell_flow_resource_limit_range_t *hard_setup = outputs->hard_setup;
  shell_flow_resource_limit_range_t *gap_launch = outputs->headroom_launch;
  shell_flow_resource_limit_range_t *gap_setup = outputs->headroom_setup;
  uint8_t *relation_launch = outputs->relation_launch;
  uint8_t *relation_setup = outputs->relation_setup;
  size_t bytes = dep->node_count * sizeof(shell_flow_resource_limit_range_t);
  if (gap_launch)
    memset(gap_launch, 0, bytes);
  if (gap_setup)
    memset(gap_setup, 0, bytes);
  if (relation_launch)
    memset(relation_launch, 0, dep->node_count);
  if (relation_setup)
    memset(relation_setup, 0, dep->node_count);
  if (soft_launch)
    memset(soft_launch, 0, bytes);
  if (hard_launch)
    memset(hard_launch, 0, bytes);
  if (soft_setup)
    memset(soft_setup, 0, bytes);
  if (hard_setup)
    memset(hard_setup, 0, bytes);
  const shell_flow_resource_limit_range_t unknown = {
      1, SHELL_DEP_SOFT_LIMIT_UNKNOWN};
  if (!(seeds & (UINT32_C(1) << resource))) {
    for (uint16_t j = 0; j < commands->invocation_count; ++j) {
      uint8_t owner = graph->points[commands->invocation[j]].owner;
      if (soft_launch)
        soft_launch[owner] = unknown;
      if (hard_launch)
        hard_launch[owner] = unknown;
      if (relation_launch)
        relation_launch[owner] = SHELL_FLOW_RESOURCE_RELATION_EITHER;
      if (gap_launch)
        gap_launch[owner] = flow_headroom_unknown;
    }
    if (soft_setup || hard_setup || relation_setup || gap_setup)
      for (uint16_t j = 0; j < commands->setup_count; ++j) {
        uint8_t owner = graph->points[commands->setup[j]].owner;
        if (soft_setup)
          soft_setup[owner] = unknown;
        if (hard_setup)
          hard_setup[owner] = unknown;
        if (relation_setup)
          relation_setup[owner] = SHELL_FLOW_RESOURCE_RELATION_EITHER;
        if (gap_setup)
          gap_setup[owner] = flow_headroom_unknown;
      }
    flow_resource_publish_possible_launches(dep, graph, commands, outputs, NULL,
                                            NULL, NULL, false);
    return;
  }
  flow_resource_lanes_t incoming[SHELL_FLOW_MAX_POINTS];
  for (uint16_t j = 0; j < graph->point_count; ++j)
    incoming[j] = (flow_resource_lanes_t){flow_resource_bottom.soft,
                                          flow_resource_bottom.hard};
  flow_resource_bounds_t entry =
      flow_limit_entry(dep->entry_resource_limits, resource, headroom != NULL);
  incoming[SHELL_FLOW_ENTRY_ID] =
      (flow_resource_lanes_t){entry.soft, entry.hard};
  if (relations) {
    memset(relations, 0, (graph->point_count + 3u) / 4u);
    flow_resource_store_relation(relations, SHELL_FLOW_ENTRY_ID,
                                 entry.relation);
  }
  if (headroom) {
    for (uint16_t j = 0; j < graph->point_count; ++j)
      headroom[j] = flow_resource_bottom.headroom;
    headroom[SHELL_FLOW_ENTRY_ID] = entry.headroom;
  }
  if (schedule->acyclic) {
    for (uint16_t j = 0; j < schedule->order.count; ++j)
      flow_soft_limit_step(dep, graph, schedule->order.points[j], incoming,
                           relations, headroom, NULL, resource);
  } else {
    flow_scheduled_work_t work;
    flow_scheduled_work_start(&work, SHELL_FLOW_MAX_POINTS, SHELL_FLOW_ENTRY_ID,
                              &schedule->components);
    uint16_t at;
    while ((at = flow_scheduled_next(&work)) != SHELL_FLOW_NO_POINT)
      flow_soft_limit_step(dep, graph, at, incoming, relations, headroom, &work,
                           resource);
  }
  bool tracks_hard = shell_dep_resource_tracks_hard(resource);
  for (uint16_t j = 0; j < commands->invocation_count; ++j) {
    uint16_t id = commands->invocation[j];
    if (incoming[id].soft.upper)
      flow_resource_publish_launch(outputs, graph->points[id].owner,
                                   flow_resource_launch_at(id, incoming,
                                                           relations, headroom,
                                                           tracks_hard));
  }
  flow_resource_publish_possible_launches(dep, graph, commands, outputs,
                                          incoming, relations, headroom,
                                          tracks_hard);
  if (soft_setup || hard_setup || relation_setup || gap_setup)
    for (uint16_t j = 0; j < commands->setup_count; ++j) {
      uint16_t id = commands->setup[j];
      uint8_t owner = graph->points[id].owner;
      if (!incoming[id].soft.upper)
        continue;
      if (soft_setup)
        soft_setup[owner] = incoming[id].soft;
      if (hard_setup)
        hard_setup[owner] = incoming[id].hard;
      if (gap_setup)
        gap_setup[owner] = headroom ? headroom[id] : flow_headroom_unknown;
      if (relation_setup)
        relation_setup[owner] = shell_dep_resource_tracks_hard(resource)
                                    ? flow_resource_relation_at(relations, id)
                                    : SHELL_FLOW_RESOURCE_RELATION_EITHER;
    }
}

void shell_flow_resource_limit_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, uint32_t seeds,
    shell_flow_soft_limit_resource_t resource,
    shell_flow_resource_limit_range_t *soft_launch,
    shell_flow_resource_limit_range_t *hard_launch,
    shell_flow_resource_limit_range_t *soft_setup) {
  const shell_flow_resource_limit_outputs_t outputs = {
      .soft_launch = soft_launch,
      .hard_launch = hard_launch,
      .soft_setup = soft_setup};
  flow_resource_limit_project(dep, graph, commands, schedule, seeds, resource,
                              &outputs, NULL, NULL);
}

void shell_flow_resource_limit_index_build_relational(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, uint32_t seeds,
    shell_flow_soft_limit_resource_t resource,
    shell_flow_resource_limit_range_t *soft_launch,
    shell_flow_resource_limit_range_t *hard_launch,
    shell_flow_resource_limit_range_t *soft_setup, uint8_t *relation_launch) {
  uint8_t relations[(SHELL_FLOW_MAX_POINTS + 3u) / 4u];
  const shell_flow_resource_limit_outputs_t outputs = {
      .soft_launch = soft_launch,
      .hard_launch = hard_launch,
      .soft_setup = soft_setup,
      .relation_launch = relation_launch};
  flow_resource_limit_project(dep, graph, commands, schedule, seeds, resource,
                              &outputs, relations, NULL);
}

void shell_flow_resource_limit_index_build_outputs(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, uint32_t seeds,
    shell_flow_soft_limit_resource_t resource,
    const shell_flow_resource_limit_outputs_t *outputs) {
  uint8_t relations[(SHELL_FLOW_MAX_POINTS + 3u) / 4u];
  if ((outputs->headroom_launch || outputs->headroom_setup) &&
      shell_dep_resource_ordered_counts(resource)) {
    /* Keep this O(points) lane demand-driven; ordinary endpoint or
     * equality queries retain their existing point storage. */
    shell_flow_resource_limit_range_t
        headroom[graph->point_count ? graph->point_count : 1u];
    flow_resource_limit_project(dep, graph, commands, schedule, seeds, resource,
                                outputs, relations, headroom);
  } else {
    flow_resource_limit_project(
        dep, graph, commands, schedule, seeds, resource, outputs,
        outputs->relation_launch || outputs->relation_setup ? relations : NULL,
        NULL);
  }
}

void shell_flow_soft_limit_index_build_phases(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, uint32_t seeds,
    shell_flow_soft_limit_resource_t resource,
    shell_flow_soft_limit_index_t *out,
    shell_flow_soft_limit_setup_index_t *setup) {
  shell_flow_resource_limit_index_build(dep, graph, commands, schedule, seeds,
                                        resource, out->launch, NULL,
                                        setup ? setup->setup : NULL);
}

void shell_flow_soft_limit_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, uint32_t seeds,
    shell_flow_soft_limit_resource_t resource,
    shell_flow_soft_limit_index_t *out) {
  shell_flow_soft_limit_index_build_phases(dep, graph, commands, schedule,
                                           seeds, resource, out, NULL);
}

void shell_flow_cpu_limit_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, shell_flow_cpu_limit_index_t *out) {
  shell_flow_soft_limit_index_build(
      dep, graph, commands, schedule,
      shell_flow_soft_limit_seed_mask(dep, graph, commands),
      SHELL_FLOW_SOFT_LIMIT_CPU, out);
}

/* An exact ID is a refinement of present. Two different known values
 * still prove presence, but a route where it is absent loses that fact. */
enum {
  FLOW_ENV_EXACT = SHELL_FLOW_ENV_UNKNOWN + 1u,
  /* Bash can mark an unset name as exported even though a child has
   * no value for it. Keep the known attribute rather than equating it
   * with an unknown or definitely unexported variable. */
  FLOW_ENV_REMOVE_NAME = UINT8_MAX - 5u,
  FLOW_ENV_UNEXPORTED_SET = UINT8_MAX - 4u,
  FLOW_ENV_EXPORTED_UNSET = UINT8_MAX - 3u,
  FLOW_ENV_UNSET = UINT8_MAX - 2u,
  FLOW_ENV_EXPORTED_MAYBE_SET = UINT8_MAX - 1u,
  FLOW_ENV_EXPORT_NAME = UINT8_MAX, /* A transfer tag, never a value. */
};
_Static_assert(FLOW_ENV_EXACT + SHELL_DEP_MAX_NODES <= FLOW_ENV_EXPORTED_UNSET,
               "environment value IDs exclude the transfer tag");

/* Both presence and byte-value queries use the same bounded lattice.
 * An unexported name, an unset name, and a marked-exported but unset
 * name are distinct shell states, even though no child sees any of them.
 * Exact value IDs retain the existing interned pool. */
_Static_assert(SHELL_FLOW_ENV_ALTERNATIVE_COUNT == sizeof(uint32_t),
               "environment alternatives pack one byte each");

static inline bool flow_env_literal_atom(uint32_t atom) {
  return atom >= FLOW_ENV_EXACT && atom < FLOW_ENV_REMOVE_NAME;
}

static bool flow_env_subsumes(uint8_t a, uint8_t b) {
  return a == b || a == SHELL_FLOW_ENV_UNKNOWN ||
         (a == SHELL_FLOW_ENV_ABSENT &&
          (b == FLOW_ENV_UNSET || b == FLOW_ENV_UNEXPORTED_SET)) ||
         (a == SHELL_FLOW_ENV_PRESENT && flow_env_literal_atom(b)) ||
         (a == FLOW_ENV_EXPORTED_MAYBE_SET &&
          (b == FLOW_ENV_EXPORTED_UNSET || b == SHELL_FLOW_ENV_PRESENT ||
           flow_env_literal_atom(b)));
}

/* Saturation collapses only the byte alternatives. Keep the two separate
 * attribute lanes and the possibility that the exported value is unset. */
static uint32_t flow_env_widen(uint32_t left, uint32_t right) {
  bool absent = false, unset = false, set = false, exported_unset = false,
       present = false;
  uint32_t states[] = {left, right};
  for (unsigned j = 0; j < 2; ++j)
    for (uint32_t state = states[j]; state; state >>= 8) {
      uint8_t atom = (uint8_t)state;
      if (atom == SHELL_FLOW_ENV_UNKNOWN)
        return SHELL_FLOW_ENV_UNKNOWN;
      absent |= atom == SHELL_FLOW_ENV_ABSENT;
      unset |= atom == FLOW_ENV_UNSET;
      set |= atom == FLOW_ENV_UNEXPORTED_SET;
      exported_unset |= atom == FLOW_ENV_EXPORTED_UNSET ||
                        atom == FLOW_ENV_EXPORTED_MAYBE_SET;
      present |= atom == SHELL_FLOW_ENV_PRESENT ||
                 atom == FLOW_ENV_EXPORTED_MAYBE_SET ||
                 flow_env_literal_atom(atom);
    }
  uint8_t nonexported = absent || (unset && set) ? SHELL_FLOW_ENV_ABSENT
                        : unset                  ? FLOW_ENV_UNSET
                        : set                    ? FLOW_ENV_UNEXPORTED_SET
                                                 : 0u;
  uint8_t exported = exported_unset && present ? FLOW_ENV_EXPORTED_MAYBE_SET
                     : exported_unset          ? FLOW_ENV_EXPORTED_UNSET
                     : present                 ? SHELL_FLOW_ENV_PRESENT
                                               : 0u;
  return nonexported && exported ? nonexported | ((uint32_t)exported << 8)
                                 : nonexported | exported;
}

static uint32_t flow_env_exact_join(uint32_t left, uint32_t right) {
  if (!left || left == right)
    return right;
  if (!right)
    return left;
  if (left == SHELL_FLOW_ENV_UNKNOWN || right == SHELL_FLOW_ENV_UNKNOWN)
    return SHELL_FLOW_ENV_UNKNOWN;
  for (; right; right >>= 8) {
    uint8_t atom = (uint8_t)right;
    bool covered = false;
    for (uint32_t state = left; state; state >>= 8)
      if (flow_env_subsumes((uint8_t)state, atom)) {
        covered = true;
        break;
      }
    if (covered)
      continue;
    uint32_t compact = 0u;
    unsigned shift = 0u;
    for (uint32_t state = left; state; state >>= 8)
      if (!flow_env_subsumes(atom, (uint8_t)state)) {
        compact |= (uint32_t)(uint8_t)state << shift;
        shift += 8u;
      }
    if (shift == 32u)
      return flow_env_widen(left, right);
    left = compact | ((uint32_t)atom << shift);
  }
  return left;
}

static shell_flow_env_presence_t flow_env_state_presence(uint32_t state) {
  bool absent = false, present = false;
  if (!state)
    return SHELL_FLOW_ENV_UNKNOWN;
  for (; state; state >>= 8) {
    uint8_t atom = (uint8_t)state;
    if (atom == SHELL_FLOW_ENV_UNKNOWN || atom == FLOW_ENV_EXPORTED_MAYBE_SET)
      return SHELL_FLOW_ENV_UNKNOWN;
    if (atom == SHELL_FLOW_ENV_ABSENT || atom == FLOW_ENV_UNSET ||
        atom == FLOW_ENV_UNEXPORTED_SET || atom == FLOW_ENV_EXPORTED_UNSET)
      absent = true;
    else
      present = true;
  }
  return absent && present ? SHELL_FLOW_ENV_UNKNOWN
         : absent          ? SHELL_FLOW_ENV_ABSENT
                           : SHELL_FLOW_ENV_PRESENT;
}

/* Successful ordinary assignments preserve export attributes, but
 * convert a previously unset scalar into a set scalar on that route. */
static uint32_t flow_env_replace_value(uint32_t before, uint8_t value) {
  uint32_t after = 0u;
  for (; before; before >>= 8) {
    uint8_t atom = (uint8_t)before;
    uint32_t selected = atom == SHELL_FLOW_ENV_UNKNOWN
                            ? FLOW_ENV_UNEXPORTED_SET | ((uint32_t)value << 8)
                        : atom == SHELL_FLOW_ENV_ABSENT ||
                                atom == FLOW_ENV_UNSET ||
                                atom == FLOW_ENV_UNEXPORTED_SET
                            ? FLOW_ENV_UNEXPORTED_SET
                            : value;
    after = flow_env_exact_join(after, selected);
  }
  return after;
}

/* A failing write could leave the old value or could assign opaque data;
 * neither alternative alone is a separate successful assignment. */
static uint32_t flow_env_attempt_value(uint32_t before) {
  return flow_env_exact_join(
      before, flow_env_replace_value(before, SHELL_FLOW_ENV_PRESENT));
}

/* Bare export sets the attribute without assigning a value. Even an
 * already proved unset variable remains absent from a child's env. */
static uint32_t flow_env_bare_export(uint32_t before) {
  uint32_t after = 0u;
  for (; before; before >>= 8) {
    uint8_t atom = (uint8_t)before;
    uint8_t selected =
        atom == FLOW_ENV_UNSET            ? FLOW_ENV_EXPORTED_UNSET
        : atom == FLOW_ENV_UNEXPORTED_SET ? SHELL_FLOW_ENV_PRESENT
        : atom == SHELL_FLOW_ENV_ABSENT || atom == SHELL_FLOW_ENV_UNKNOWN
            ? FLOW_ENV_EXPORTED_MAYBE_SET
            : atom;
    after = flow_env_exact_join(after, selected);
  }
  return after;
}

/* Removing only the export attribute cannot unset a set scalar, nor
 * manufacture a value for an unset one. No assignment is implied. */
static uint32_t flow_env_bare_remove(uint32_t before) {
  uint32_t after = 0u;
  for (; before; before >>= 8) {
    uint8_t atom = (uint8_t)before;
    uint8_t selected = atom == FLOW_ENV_UNSET || atom == FLOW_ENV_EXPORTED_UNSET
                           ? FLOW_ENV_UNSET
                       : atom == SHELL_FLOW_ENV_PRESENT ||
                               flow_env_literal_atom(atom) ||
                               atom == FLOW_ENV_UNEXPORTED_SET
                           ? FLOW_ENV_UNEXPORTED_SET
                           : SHELL_FLOW_ENV_ABSENT;
    after = flow_env_exact_join(after, selected);
  }
  return after;
}

/* Zero is the unreached meet identity, not proof of absence. Invocation
 * can start an opaque transition; a successful return assigns a constant
 * for the matching scalar only. Reaching an open cannot commit a change. */
static inline uint32_t
flow_env_after(const shell_flow_point_t *point, const uint8_t *actions,
               const shell_flow_owner_set_t *replace,
               const shell_flow_owner_set_t *assigned_failure,
               uint32_t before) {
  /* A substitution may assign data even when it returns failure. Only
   * the separate successful store port establishes materialized bytes. */
  if (point->kind == SHELL_FLOW_CAPTURE_ATTEMPT && actions[point->owner])
    return flow_env_attempt_value(before);
  if ((point->kind == SHELL_FLOW_ENTRY_SCALAR_STORE ||
       point->kind == SHELL_FLOW_JOB_CAPTURE ||
       point->kind == SHELL_FLOW_CAPTURE_SUCCESS) &&
      actions[point->owner])
    return flow_env_replace_value(before, actions[point->owner]);
  if (point->kind == SHELL_FLOW_INVOKE) {
    uint8_t action = actions[point->owner];
    if (shell_flow_owner_contains(replace, point->owner))
      return flow_env_attempt_value(before);
    if (action == FLOW_ENV_EXPORT_NAME)
      return flow_env_exact_join(before, flow_env_bare_export(before));
    if (action == FLOW_ENV_REMOVE_NAME)
      return flow_env_exact_join(before, flow_env_bare_remove(before));
    return action ? SHELL_FLOW_ENV_UNKNOWN : before;
  }
  if (point->kind == SHELL_FLOW_RETURN_FAILURE &&
      shell_flow_owner_contains(assigned_failure, point->owner))
    return flow_env_replace_value(before, actions[point->owner]);
  if (point->kind == SHELL_FLOW_RETURN_SUCCESS) {
    uint8_t action = actions[point->owner];
    if (shell_flow_owner_contains(replace, point->owner))
      return flow_env_replace_value(before, action);
    if (action == FLOW_ENV_EXPORT_NAME)
      return flow_env_bare_export(before);
    if (action == FLOW_ENV_REMOVE_NAME)
      return flow_env_bare_remove(before);
    if (action && action != FLOW_ENV_EXPORT_NAME)
      return action;
  }
  return before;
}

static inline SHELL_NONNULL(1, 3, 4, 5, 6) void flow_env_step(
    const shell_flow_graph_t *graph, uint16_t at, const uint8_t *actions,
    const shell_flow_owner_set_t *replace,
    const shell_flow_owner_set_t *assigned_failure, uint32_t *incoming,
    flow_scheduled_work_t *work) {
  const shell_flow_point_t *point = &graph->points[at];
  uint32_t after =
      point->kind == SHELL_FLOW_SCOPE_RESTORE
          ? incoming[shell_flow_scope_entry_id(at, point->returning_status)]
          : flow_env_after(point, actions, replace, assigned_failure,
                           incoming[at]);
  if (work && point->kind == SHELL_FLOW_SCOPE_ENTRY)
    flow_scope_requeue(work, at,
                       incoming[at + SHELL_FLOW_SCOPE_SUCCESS_OFFSET] != 0,
                       incoming[at + SHELL_FLOW_SCOPE_FAILURE_OFFSET] != 0);
  shell_flow_adjacency_t next = shell_flow_outgoing(graph, at);
  for (uint16_t i = 0; i < next.count; ++i) {
    uint16_t to = next.points[i];
    uint32_t prior = incoming[to];
    incoming[to] = flow_env_exact_join(prior, after);
    if (work && incoming[to] != prior)
      flow_scheduled_queue(work, to);
  }
}

/* Share the bounded interned value pool across explicit exports and
 * actual scalar writes. A capacity miss loses bytes, not membership. */
static SHELL_NONNULL(1, 3, 4) uint8_t
    flow_env_intern_value(const char *bytes, size_t length,
                          shell_flow_env_value_index_t *out,
                          uint8_t table[256]) {
  uint32_t hash = UINT32_C(2166136261);
  for (size_t j = 0; j < length; ++j)
    hash = (hash ^ (unsigned char)bytes[j]) * UINT32_C(16777619);
  uint8_t pos = (uint8_t)(hash ^ (hash >> 16));
  for (; table[pos]; ++pos) {
    unsigned id = table[pos] - FLOW_ENV_EXACT;
    if (out->length[id] == length &&
        !memcmp(out->values + out->offset[id], bytes, length))
      return table[pos];
  }
  if (out->value_count == SHELL_DEP_MAX_NODES ||
      length > SHELL_FLOW_ENV_VALUE_BYTES - out->used)
    return SHELL_FLOW_ENV_PRESENT;
  unsigned id = out->value_count++;
  out->offset[id] = out->used;
  out->length[id] = (uint16_t)length;
  memcpy(out->values + out->used, bytes, length);
  out->used += (uint16_t)length;
  return table[pos] = (uint8_t)(id + FLOW_ENV_EXACT);
}

typedef struct {
  shell_flow_env_scalar_value_fn lookup;
  void *context;
  uint8_t owner;
} flow_env_assignment_lookup_t;

static bool flow_env_assignment_value(const char *name, size_t width,
                                      const char **value, size_t *length,
                                      void *context) {
  flow_env_assignment_lookup_t *query = context;
  return query->lookup(name, width, query->owner, value, length,
                       query->context) &&
         *value;
}

/* Only the selected operand of a certified export reaches this
 * projection. Decoding still uses assignment rather than argument rules. */
static SHELL_NONNULL(1, 5, 6) uint8_t flow_env_declare_literal(
    const shell_dep_cmd_t *cmd, uint8_t owner, uint32_t i, size_t name_length,
    shell_flow_env_value_index_t *out, uint8_t table[256],
    shell_flow_env_scalar_value_fn lookup, void *context,
    shell_dep_entry_character_mode_t characters,
    shell_flow_env_document_value_fn document_value) {
  size_t start = name_length + 1u;
  char bytes[SHELL_FLOW_ENV_LITERAL_BYTES];
  size_t length;
  shell_dep_doc_t value = {.kind = SHELL_DOC_ENVVAR,
                           .value = cmd->tokens[i] + start,
                           .value_len = (uint32_t)(cmd->token_lens[i] - start)};
  if (shell_dep_doc_write_exact_scalar_value(&value, bytes, sizeof bytes,
                                             &length))
    return flow_env_intern_value(bytes, length, out, table);
  const char *actual;
  if (document_value &&
      document_value(owner, SHELL_FLOW_NO_OWNER, i, &actual, &length,
                     context) &&
      actual && length <= sizeof bytes && !memchr(actual, 0, length))
    return flow_env_intern_value(actual, length, out, table);
  flow_env_assignment_lookup_t query = {lookup, context, owner};
  if (lookup && shell_word_write_bound_assignment_value(
                    value.value, value.value_len, flow_env_assignment_value,
                    &query, characters, bytes, sizeof bytes, &length))
    return flow_env_intern_value(bytes, length, out, table);
  return SHELL_FLOW_ENV_PRESENT;
}

/* Plain writes are represented by dedicated successful store points.
 * Their failures bypass the store, rather than inheriting the new value.
 * Only reached occurrences consume space in the existing value pool. */
static SHELL_NONNULL(1, 2, 3, 5, 7) bool flow_env_scalar_stores(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const char *name, size_t length, uint8_t actions[SHELL_DEP_MAX_NODES],
    shell_flow_env_value_index_t *exact, uint8_t table[256],
    shell_flow_env_document_value_fn document_value, void *context) {
  shell_flow_point_set_t reached;
  bool ready = false, generates = false;
  for (uint16_t at = 0; at < graph->point_count; ++at) {
    const shell_flow_point_t *point = &graph->points[at];
    bool captured = point->kind == SHELL_FLOW_CAPTURE_ATTEMPT ||
                    point->kind == SHELL_FLOW_CAPTURE_SUCCESS;
    if (captured) {
      if (!shell_dep_doc_env_name_equals(
              &dep->nodes[point->capture_document].doc, name, length))
        continue;
    } else if ((point->kind != SHELL_FLOW_ENTRY_SCALAR_STORE &&
                point->kind != SHELL_FLOW_JOB_CAPTURE) ||
               !flow_job_capture_matches(dep, point, name, length))
      continue;
    if (!ready) {
      shell_flow_forward_index(graph, SHELL_FLOW_ENTRY_ID, &reached);
      ready = true;
    }
    if (!shell_flow_point_contains(&reached, at))
      continue;
    if (point->kind == SHELL_FLOW_CAPTURE_ATTEMPT) {
      if (!actions[point->owner])
        actions[point->owner] = SHELL_FLOW_ENV_PRESENT;
      generates = true;
      continue;
    }
    uint8_t target = point->kind == SHELL_FLOW_ENTRY_SCALAR_STORE
                         ? point->entry_scalar_document
                         : point->job_capture_document;
    if (point->kind == SHELL_FLOW_ENTRY_SCALAR_STORE &&
        graph->entry_scalar_alias_value[point->owner])
      target = graph->entry_scalar_alias_value[point->owner] - 1u;
    char bytes[SHELL_FLOW_ENV_LITERAL_BYTES];
    size_t written;
    uint8_t value = SHELL_FLOW_ENV_PRESENT;
    bool known =
        exact &&
        (captured
             ? graph->capture_producer[point->owner] &&
                   flow_literal_captured_bytes(
                       dep, graph->capture_producer[point->owner] - 1u, bytes,
                       sizeof bytes, &written)
             : shell_dep_doc_write_exact_scalar_value(
                   &dep->nodes[target].doc, bytes, sizeof bytes, &written));
    if (known)
      value = flow_env_intern_value(bytes, written, exact, table);
    else if (exact && !captured && document_value) {
      const char *actual;
      if (document_value(point->owner, target, UINT32_MAX, &actual, &written,
                         context) &&
          actual && written <= sizeof bytes && !memchr(actual, 0, written))
        value = flow_env_intern_value(actual, written, exact, table);
    }
    actions[point->owner] = value;
    generates = true;
  }
  return generates;
}

static SHELL_NONNULL(1, 2, 3, 6) void flow_env_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands, const shell_flow_order_t *order,
    const shell_flow_components_t *components, const char *name, size_t length,
    uint8_t *launch, shell_flow_env_value_index_t *exact, bool exec_entry,
    shell_flow_env_scalar_value_fn lookup, void *context,
    shell_flow_env_document_value_fn document_value,
    shell_flow_env_writer_target_fn writer_target) {
  uint8_t table[256];
  if (exact)
    memset(table, 0, sizeof table);
  bool cwd_name = (length == 3 && !memcmp(name, "PWD", 3)) ||
                  (length == 6 && !memcmp(name, "OLDPWD", 6));
  if (exact)
    for (unsigned j = 0; j < SHELL_DEP_MAX_NODES; ++j)
      exact->alternatives[j] = SHELL_FLOW_ENV_UNKNOWN;
  else
    memset(launch, SHELL_FLOW_ENV_UNKNOWN, SHELL_DEP_MAX_NODES);
  uint8_t actions[SHELL_DEP_MAX_NODES] = {0};
  shell_flow_owner_set_t replace = {0}, empty_reads = {0}, prefixed;
  shell_flow_owner_set_t assigned_failure = {0}, success_owners = {0},
                         dynamic_replacements = {0};
  bool prefixes_ready = false;
  uint8_t export_operand[SHELL_DEP_MAX_NODES];
  for (uint16_t i = 0; i < commands->invocation_count; ++i) {
    uint8_t owner = graph->points[commands->invocation[i]].owner;
    const shell_dep_cmd_t *cmd = &dep->nodes[owner].cmd;
    if (cmd->effective_exec_environment == SHELL_DEP_EXEC_ENV_CLEARED) {
      /* A replacement starts with no exported entries even if there were
       * no assignments to the queried name (and therefore no flow work).
       * The empty child environment is not a shell-state transfer. */
      if (!exec_entry) {
        if (exact)
          exact->alternatives[owner] = SHELL_FLOW_ENV_ABSENT;
        else
          launch[owner] = SHELL_FLOW_ENV_ABSENT;
      }
      continue;
    }
    uint16_t effect = cmd->status_env;
    /* Neither the admitted pipeline invocation nor termination of a
     * bounded child shell transfers an export change into the parent. */
    if (shell_dep_pipeline_invocation(cmd) ||
        shell_dep_child_exit(cmd->status_shell_exit) ||
        (shell_dep_child_state_transfer(cmd) &&
         !shell_dep_env_operation(effect) && effect != SHELL_DEP_ENV_CWD))
      continue;
    /* wait -p clears its result variable before selecting a child and may
     * then assign a PID, even on a nonzero raw return. An old exported
     * literal is not preserved. Export membership after that assignment
     * depends on shell options and writable state; keep it opaque. The
     * certified request owns no other variable. */
    shell_dep_wait_result_request_t waited;
    if (shell_dep_wait_parent_result_request(cmd, &waited)) {
      if (!prefixes_ready) {
        prefixed = flow_scalar_prefixed_owners(dep);
        prefixes_ready = true;
      }
      if (!shell_flow_owner_contains(&prefixed, owner)) {
        if (waited.result.length == length &&
            !memcmp(waited.result.name, name, length))
          actions[owner] = SHELL_FLOW_ENV_UNKNOWN;
        continue;
      }
      /* A same-name prefix is not a proof of restoration for wait -p. */
      actions[owner] = SHELL_FLOW_ENV_UNKNOWN;
      continue;
    }
    shell_dep_getopts_scalar_effect_t options =
        shell_dep_getopts_scalar_effect(cmd, name, length);
    if (options != SHELL_DEP_GETOPTS_SCALAR_NOT_PARENT) {
      if (!prefixes_ready) {
        prefixed = flow_scalar_prefixed_owners(dep);
        prefixes_ready = true;
      }
      if (shell_flow_owner_contains(&prefixed, owner) ||
          options == SHELL_DEP_GETOPTS_SCALAR_OPAQUE)
        actions[owner] = SHELL_FLOW_ENV_UNKNOWN;
      else if (options == SHELL_DEP_GETOPTS_SCALAR_REPLACE) {
        actions[owner] = SHELL_FLOW_ENV_PRESENT;
        shell_flow_owner_insert(&replace, owner);
      }
      continue;
    }
    /* The attached dynamic destination remains an opaque write unless
     * the same graph catalog has selected an actual ordinary name.
     * Request identity and byte extent are independent. */
    shell_dep_printf_scalar_ref_t dynamic;
    if (shell_dep_printf_dynamic_assignment_source(dep, owner, &dynamic)) {
      if (!prefixes_ready) {
        prefixed = flow_scalar_prefixed_owners(dep);
        prefixes_ready = true;
      }
      const char *actual;
      size_t width;
      if ((!cmd->has_redirections ||
           shell_dep_literal_setup_preserves_scalars(cmd)) &&
          !cmd->backgrounded && !cmd->status_pipeline &&
          !(cmd->group_kinds & SHELL_GROUP_SUBSHELL) &&
          !shell_flow_owner_contains(&prefixed, owner) && writer_target &&
          writer_target(owner, &actual, &width, context) && actual) {
        if (width == length && !memcmp(actual, name, length)) {
          actions[owner] = SHELL_FLOW_ENV_PRESENT;
          shell_flow_owner_insert(&replace, owner);
          shell_flow_owner_insert(&dynamic_replacements, owner);
        }
      } else
        actions[owner] = SHELL_FLOW_ENV_UNKNOWN;
      continue;
    }
    /* A supported foreground printf -v request owns only one ordinary
     * variable, not its export attribute or the other exported names.
     * Temporary assignment and isolated-child interactions are separate. */
    shell_dep_printf_assignment_request_t write;
    if ((!cmd->has_redirections ||
         shell_dep_literal_setup_preserves_scalars(cmd)) &&
        !cmd->backgrounded && !cmd->status_pipeline &&
        !(cmd->group_kinds & SHELL_GROUP_SUBSHELL) &&
        shell_dep_printf_assignment_request(dep, owner, &write)) {
      if (!prefixes_ready) {
        prefixed = flow_scalar_prefixed_owners(dep);
        prefixes_ready = true;
      }
      if (!shell_flow_owner_contains(&prefixed, owner)) {
        if (write.name_length == length && !memcmp(write.name, name, length)) {
          actions[owner] = SHELL_FLOW_ENV_PRESENT;
          shell_flow_owner_insert(&replace, owner);
        }
        continue;
      }
    }
    /* The retained read-role certificate fixes one writable ordinary
     * destination and excludes dynamic option/data writes. A certified
     * physical setup or inherited input may still supply unknown bytes.
     * Only the independent literal-frame helper can certify a value. */
    const char *read_name;
    size_t read_width;
    if (!cmd->backgrounded && !cmd->status_pipeline &&
        !(cmd->group_kinds & SHELL_GROUP_SUBSHELL) &&
        shell_dep_read_plain_target(cmd, &read_name, &read_width) &&
        (!cmd->has_redirections || cmd->status_file_redirections ||
         shell_flow_read_process_framing(graph, owner) !=
             SHELL_FLOW_READ_FRAMING_UNKNOWN)) {
      if (!prefixes_ready) {
        prefixed = flow_scalar_prefixed_owners(dep);
        prefixes_ready = true;
      }
      /* A separately modeled own IFS= prefix is not an environment
       * transfer. Other retained command-local prefixes remain excluded. */
      if (!shell_flow_owner_contains(&prefixed, owner)) {
        if (read_width == length && !memcmp(read_name, name, length)) {
          actions[owner] = SHELL_FLOW_ENV_PRESENT;
          shell_flow_owner_insert(&replace, owner);
        }
        continue;
      }
    }
    if (!cmd->backgrounded && !cmd->status_pipeline &&
        !(cmd->group_kinds & SHELL_GROUP_SUBSHELL) &&
        (!cmd->has_redirections || cmd->status_file_redirections ||
         shell_flow_read_process_framing(graph, owner) !=
             SHELL_FLOW_READ_FRAMING_UNKNOWN)) {
      shell_dep_read_scalar_effect_t input =
          shell_dep_read_scalar_effect(cmd, name, length);
      if (input != SHELL_DEP_READ_SCALAR_NOT_PARENT) {
        if (!prefixes_ready) {
          prefixed = flow_scalar_prefixed_owners(dep);
          prefixes_ready = true;
        }
        if (shell_flow_owner_contains(&prefixed, owner) ||
            input == SHELL_DEP_READ_SCALAR_OPAQUE)
          actions[owner] = SHELL_FLOW_ENV_UNKNOWN;
        else if (input == SHELL_DEP_READ_SCALAR_REPLACE ||
                 input == SHELL_DEP_READ_SCALAR_EMPTY) {
          actions[owner] = SHELL_FLOW_ENV_PRESENT;
          shell_flow_owner_insert(&replace, owner);
          if (input == SHELL_DEP_READ_SCALAR_EMPTY)
            shell_flow_owner_insert(&empty_reads, owner);
        }
        continue;
      }
    }
    if (!effect &&
        shell_dep_literal_builtin_preserves_scalar(cmd, name, length)) {
      if (!prefixes_ready) {
        prefixed = flow_scalar_prefixed_owners(dep);
        prefixes_ready = true;
      }
      if (!shell_flow_owner_contains(&prefixed, owner))
        continue;
    }
    if (!effect || (effect == SHELL_DEP_ENV_CWD && cwd_name)) {
      actions[owner] = SHELL_FLOW_ENV_UNKNOWN;
      continue;
    }
    uint16_t operation = shell_dep_env_operation(effect);
    if (!operation)
      continue;
    uint32_t operand =
        shell_dep_env_matching_operand(cmd, operation, name, length);
    if (operand == cmd->token_count)
      continue;
    if (operation == SHELL_DEP_ENV_EXPORT) {
      if (cmd->token_lens[operand] == length) {
        actions[owner] = FLOW_ENV_EXPORT_NAME;
      } else {
        actions[owner] = SHELL_FLOW_ENV_PRESENT;
        if (exact)
          export_operand[owner] = (uint8_t)operand;
      }
    } else {
      actions[owner] = operation == SHELL_DEP_ENV_UNSET ? FLOW_ENV_UNSET
                       : cmd->token_lens[operand] == length
                           ? FLOW_ENV_REMOVE_NAME
                           : FLOW_ENV_UNEXPORTED_SET;
    }
  }

  for (uint16_t i = 0; i < commands->success_count; ++i)
    shell_flow_owner_insert(&success_owners,
                            graph->points[commands->success[i]].owner);
  bool generates = false;
  for (uint16_t i = 0; i < commands->success_count; ++i) {
    uint8_t owner = graph->points[commands->success[i]].owner;
    uint8_t action = actions[owner];
    if (!action || action == SHELL_FLOW_ENV_UNKNOWN)
      continue;
    if (action == FLOW_ENV_EXPORT_NAME) {
      generates = true;
      /* A successful bare export exposes the already set ordinary value.
       * Lookup at the same invocation, not the later exported observation.
       * If unset or unproved, preserve the existing conservative recipe. */
      if (exact && lookup) {
        if (!prefixes_ready) {
          prefixed = flow_scalar_prefixed_owners(dep);
          prefixes_ready = true;
        }
        const char *actual;
        size_t actual_length;
        if (!shell_flow_owner_contains(&prefixed, owner) &&
            lookup(name, length, owner, &actual, &actual_length, context) &&
            actual && actual_length <= SHELL_FLOW_ENV_LITERAL_BYTES &&
            !memchr(actual, 0, actual_length)) {
          actions[owner] =
              flow_env_intern_value(actual, actual_length, exact, table);
          generates = true;
        }
      }
      continue;
    }
    generates = true;
    if (!exact)
      break;
    /* Only a reachable raw success consumes the bounded literal pool.
     * The invocation still kills prior proof on a failure-only path. */
    if (shell_flow_owner_contains(&replace, owner)) {
      if (shell_flow_owner_contains(&empty_reads, owner)) {
        actions[owner] = flow_env_intern_value("", 0u, exact, table);
        continue;
      }
      shell_dep_printf_assignment_request_t write;
      char bytes[SHELL_FLOW_ENV_LITERAL_BYTES];
      size_t written;
      if (shell_dep_printf_literal_assignment_bytes(dep, owner, &write, bytes,
                                                    sizeof bytes, &written) ||
          flow_literal_read_bytes(dep, owner, &write, bytes, sizeof bytes,
                                  &written))
        actions[owner] = flow_env_intern_value(bytes, written, exact, table);
      else if (document_value &&
               (shell_flow_owner_contains(&dynamic_replacements, owner) ||
                (shell_dep_printf_passive_assignment_request(dep, owner,
                                                             &write) &&
                 write.name_length == length &&
                 !memcmp(write.name, name, length)))) {
        const char *actual;
        if (document_value(owner, owner, UINT32_MAX, &actual, &written,
                           context) &&
            actual && written <= sizeof bytes && !memchr(actual, 0, written))
          actions[owner] = flow_env_intern_value(actual, written, exact, table);
      }
      continue;
    }
    if (action == SHELL_FLOW_ENV_PRESENT) {
      const shell_dep_cmd_t *cmd = &dep->nodes[owner].cmd;
      if (lookup && !prefixes_ready) {
        prefixed = flow_scalar_prefixed_owners(dep);
        prefixes_ready = true;
      }
      shell_flow_env_scalar_value_fn selected =
          lookup && !shell_flow_owner_contains(&prefixed, owner) ? lookup
                                                                 : NULL;
      actions[owner] = flow_env_declare_literal(
          cmd, owner, export_operand[owner], length, exact, table, selected,
          context, dep->entry_character_mode, selected ? document_value : NULL);
    }
  }
  /* A pure assigned failure is an independent raw-return transfer,
   * not an assertion that the entire command including setup succeeded. */
  for (uint16_t i = 0; i < commands->failure_count; ++i) {
    uint8_t owner = graph->points[commands->failure[i]].owner;
    if (!shell_flow_owner_contains(&replace, owner) ||
        shell_flow_owner_contains(&success_owners, owner))
      continue;
    shell_dep_printf_assignment_request_t write;
    char bytes[SHELL_FLOW_ENV_LITERAL_BYTES];
    size_t written;
    if (flow_literal_read_assigned_failure_bytes(dep, owner, &write, bytes,
                                                 sizeof bytes, &written) &&
        write.name_length == length && !memcmp(write.name, name, length)) {
      actions[owner] = exact
                           ? flow_env_intern_value(bytes, written, exact, table)
                           : SHELL_FLOW_ENV_PRESENT;
      shell_flow_owner_insert(&assigned_failure, owner);
      generates = true;
    }
  }
  if (exact || generates)
    generates |= flow_env_scalar_stores(dep, graph, name, length, actions,
                                        exact, table, document_value, context);
  if (!generates)
    return;
  uint32_t incoming[SHELL_FLOW_MAX_POINTS] = {0};
  incoming[SHELL_FLOW_ENTRY_ID] = SHELL_FLOW_ENV_UNKNOWN;
  if (order) {
    for (uint16_t i = 0; i < order->count; ++i)
      flow_env_step(graph, order->points[i], actions, &replace,
                    &assigned_failure, incoming, NULL);
  } else {
    flow_scheduled_work_t work;
    flow_scheduled_work_start(&work, SHELL_FLOW_MAX_POINTS, SHELL_FLOW_ENTRY_ID,
                              components);
    uint16_t at;
    while ((at = flow_scheduled_next(&work)) != SHELL_FLOW_NO_POINT)
      flow_env_step(graph, at, actions, &replace, &assigned_failure, incoming,
                    &work);
  }
  for (uint16_t i = 0; i < commands->invocation_count; ++i) {
    uint16_t at = commands->invocation[i];
    uint8_t owner = graph->points[at].owner;
    const shell_dep_cmd_t *cmd = &dep->nodes[owner].cmd;
    /* A certified parent-shell wait supplies a barrier request, not
     * an external child. Its incoming environment can qualify the request,
     * but does not establish that the wait will succeed. A preserving exec
     * supplies the replaced process with the same incoming exported state.
     * This is independent of whether the replacement can be started. */
    bool publish;
    if (exec_entry)
      publish = cmd->effective_exec_environment != SHELL_DEP_EXEC_ENV_UNPROVED;
    else
      publish =
          cmd->effective_exec_environment != SHELL_DEP_EXEC_ENV_CLEARED &&
          (cmd->status_env == SHELL_DEP_ENV_EXTERNAL ||
           cmd->status_env == SHELL_DEP_ENV_EXPORT_REPORT ||
           cmd->effective_exec_environment == SHELL_DEP_EXEC_ENV_PRESERVED ||
           shell_dep_pipeline_external_return(cmd) ||
           (commands->async_launch_count &&
            shell_dep_wait_all_termination_request(cmd)));
    if (publish) {
      if (exact)
        exact->alternatives[owner] = incoming[at];
      else
        launch[owner] = (uint8_t)flow_env_state_presence(incoming[at]);
    }
  }
  if (exec_entry)
    return;
  /* The shared status point of a certified cohort has the incoming
   * parent state: any supported local setup belongs to its own child.
   * Publish the environment at possible launch, without adding sequential
   * invocation or raw-return points. */
  uint16_t cursor = 0;
  for (uint16_t at; (at = flow_next_launch_cohort(dep, graph, &cursor)) !=
                    SHELL_FLOW_NO_POINT;) {
    if (!incoming[at])
      continue;
    uint8_t member = graph->points[at].owner;
    for (uint8_t owner; (owner = flow_next_cohort_external(dep, &member)) !=
                        SHELL_FLOW_NO_OWNER;) {
      if (exact)
        exact->alternatives[owner] = incoming[at];
      else
        launch[owner] = (uint8_t)flow_env_state_presence(incoming[at]);
    }
  }
  /* Parent launches read the incoming environment at their own point.
   * The command never enters the transfer census for the parent shell. */
  for (uint16_t i = 0; i < commands->async_launch_count; ++i) {
    uint16_t at = commands->async_launch[i];
    uint8_t owner = graph->points[at].owner;
    if (exact)
      exact->alternatives[owner] = incoming[at];
    else
      launch[owner] = (uint8_t)flow_env_state_presence(incoming[at]);
  }
}

void shell_flow_env_index_build(const shell_dep_graph_t *dep,
                                const shell_flow_graph_t *graph,
                                const shell_flow_command_index_t *commands,
                                const shell_flow_order_t *order,
                                const char *name, size_t length,
                                shell_flow_env_index_t *out) {
  flow_env_index_build(dep, graph, commands, order, NULL, name, length,
                       out->launch, NULL, false, NULL, NULL, NULL, NULL);
}

void shell_flow_env_index_build_scheduled(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, const char *name, size_t length,
    shell_flow_env_index_t *out) {
  flow_env_index_build(
      dep, graph, commands,
      schedule && schedule->acyclic ? &schedule->order : NULL,
      schedule && !schedule->acyclic ? &schedule->components : NULL, name,
      length, out->launch, NULL, false, NULL, NULL, NULL, NULL);
}

void shell_flow_env_index_build_scheduled_with_writer_targets(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, const char *name, size_t length,
    shell_flow_env_index_t *out, shell_flow_env_writer_target_fn writer_target,
    void *context) {
  flow_env_index_build(
      dep, graph, commands,
      schedule && schedule->acyclic ? &schedule->order : NULL,
      schedule && !schedule->acyclic ? &schedule->components : NULL, name,
      length, out->launch, NULL, false, NULL, context, NULL, writer_target);
}

static SHELL_NONNULL(1, 2, 3, 5, 7) void flow_env_value_index_project(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, const char *name, size_t length,
    shell_flow_env_value_index_t *out, bool exec_entry,
    shell_flow_env_scalar_value_fn lookup, void *context,
    shell_flow_env_document_value_fn document_value,
    shell_flow_env_writer_target_fn writer_target) {
  out->value_count = 0;
  out->used = 0;
  flow_env_index_build(dep, graph, commands,
                       schedule && schedule->acyclic ? &schedule->order : NULL,
                       schedule && !schedule->acyclic ? &schedule->components
                                                      : NULL,
                       name, length, NULL, out, exec_entry, lookup, context,
                       document_value, writer_target);
}

void shell_flow_env_value_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, const char *name, size_t length,
    shell_flow_env_value_index_t *out) {
  flow_env_value_index_project(dep, graph, commands, schedule, name, length,
                               out, false, NULL, NULL, NULL, NULL);
}

void shell_flow_env_exec_entry_value_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, const char *name, size_t length,
    shell_flow_env_value_index_t *out) {
  flow_env_value_index_project(dep, graph, commands, schedule, name, length,
                               out, true, NULL, NULL, NULL, NULL);
}

void shell_flow_env_bound_value_index_build(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, const char *name, size_t length,
    shell_flow_env_scalar_value_fn lookup, void *context, bool exec_entry,
    shell_flow_env_value_index_t *out) {
  flow_env_value_index_project(dep, graph, commands, schedule, name, length,
                               out, exec_entry, lookup, context, NULL, NULL);
}

void shell_flow_env_bound_value_index_build_with_documents(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, const char *name, size_t length,
    shell_flow_env_scalar_value_fn lookup, void *context, bool exec_entry,
    shell_flow_env_value_index_t *out,
    shell_flow_env_document_value_fn document_value) {
  flow_env_value_index_project(dep, graph, commands, schedule, name, length,
                               out, exec_entry, lookup, context, document_value,
                               NULL);
}

void shell_flow_env_bound_value_index_build_with_writer_targets(
    const shell_dep_graph_t *dep, const shell_flow_graph_t *graph,
    const shell_flow_command_index_t *commands,
    const shell_flow_schedule_t *schedule, const char *name, size_t length,
    shell_flow_env_scalar_value_fn lookup, void *context, bool exec_entry,
    shell_flow_env_value_index_t *out,
    shell_flow_env_document_value_fn document_value,
    shell_flow_env_writer_target_fn writer_target) {
  flow_env_value_index_project(dep, graph, commands, schedule, name, length,
                               out, exec_entry, lookup, context, document_value,
                               writer_target);
}

shell_flow_env_presence_t
shell_flow_env_value_presence(const shell_flow_env_value_index_t *index,
                              uint8_t owner) {
  return flow_env_state_presence(index->alternatives[owner]);
}

bool shell_flow_env_known_value(const shell_flow_env_value_index_t *index,
                                uint8_t owner, const char **value,
                                size_t *length) {
  uint32_t fact = index->alternatives[owner];
  if (!flow_env_literal_atom(fact))
    return false;
  unsigned literal = fact - FLOW_ENV_EXACT;
  *value = index->values + index->offset[literal];
  *length = index->length[literal];
  return true;
}

shell_flow_env_alternatives_t
shell_flow_env_value_alternatives(const shell_flow_env_value_index_t *index,
                                  uint8_t owner) {
  uint32_t state = index->alternatives[owner];
  shell_flow_env_alternatives_t out = {0};
  if (!state || state == SHELL_FLOW_ENV_UNKNOWN ||
      state == FLOW_ENV_EXPORTED_MAYBE_SET) {
    out.may_be_absent = out.opaque_value = true;
    return out;
  }
  for (; state; state >>= 8) {
    uint8_t atom = (uint8_t)state;
    if (atom == SHELL_FLOW_ENV_ABSENT || atom == FLOW_ENV_UNSET ||
        atom == FLOW_ENV_UNEXPORTED_SET || atom == FLOW_ENV_EXPORTED_UNSET)
      out.may_be_absent = true;
    else if (atom == FLOW_ENV_EXPORTED_MAYBE_SET)
      out.may_be_absent = out.opaque_value = true;
    else if (atom == SHELL_FLOW_ENV_PRESENT)
      out.opaque_value = true;
    else {
      unsigned id = atom - FLOW_ENV_EXACT;
      out.literals[out.count++] = (shell_flow_env_literal_t){
          index->values + index->offset[id], index->length[id]};
    }
  }
  return out;
}

enum { FLOW_ONE_EMPTY = 1u, FLOW_ONE_MIXED = UINT8_MAX };

/* Mixed records alternative histories, not two labels on one path. */
static inline SHELL_NONNULL(1) bool flow_one_join(uint8_t *at,
                                                  uint8_t history) {
  uint8_t old = *at;
  if (old == history || old == FLOW_ONE_MIXED ||
      (history <= FLOW_ONE_EMPTY && old))
    return false;
  *at = old <= FLOW_ONE_EMPTY ? history : FLOW_ONE_MIXED;
  return true;
}

static inline SHELL_NONNULL(1) bool flow_one_visit(uint8_t *history,
                                                   uint8_t raw_label) {
  if (raw_label) {
    uint8_t label = (uint8_t)(raw_label + 1u);
    if (*history > FLOW_ONE_EMPTY && *history != label)
      return false;
    *history = label;
  }
  return true;
}

/* A supplied exit index selects only edges leaving the active SCC.
 * Otherwise propagate to all successors, including local edges. */
static inline SHELL_NONNULL(1, 4) void flow_budget_one_successors(
    const shell_flow_graph_t *graph, uint16_t id, uint8_t history,
    uint8_t *incoming, flow_scheduled_work_t *work,
    const shell_flow_components_t *exit_index,
    const shell_flow_edge_cuts_t *resets) {
  shell_flow_adjacency_t next = flow_retained_outgoing(graph, id, resets);
  for (uint16_t e = 0; e < next.count; ++e) {
    uint16_t to = next.points[e];
    if (exit_index && exit_index->component[to] == work->component)
      continue;
    if (flow_one_join(&incoming[to], history) && work)
      flow_scheduled_queue(work, to);
  }
}

typedef struct {
  uint16_t first, end;
} flow_observation_range_t;

/* NULL offsets select the original dense one-observation-per-point form. */
static inline flow_observation_range_t
flow_observation_range(const uint16_t *offsets, uint16_t point) {
  return offsets
             ? (flow_observation_range_t){offsets[point], offsets[point + 1u]}
             : (flow_observation_range_t){point, (uint16_t)(point + 1u)};
}

/* A NULL worklist means callers already arranged topological order.
 * Return the crossing observation, which is the point for dense callers. */
static inline SHELL_NONNULL(1, 3, 5) uint16_t
    flow_label_one_step(const shell_flow_graph_t *graph, uint16_t id,
                        const uint8_t *labels, const uint16_t *offsets,
                        uint8_t *incoming, flow_scheduled_work_t *work,
                        const shell_flow_edge_cuts_t *resets) {
  uint8_t history = incoming[id];
  flow_observation_range_t span = flow_observation_range(offsets, id);
  for (uint16_t k = span.first; k < span.end; ++k)
    if (!flow_one_visit(&history, labels[k]))
      return k;
  if (history)
    flow_budget_one_successors(graph, id, history, incoming, work, NULL,
                               resets);
  return SHELL_FLOW_NO_POINT;
}

/* A representative is usable as a witness only when the first label has
 * exactly one local occurrence and no second label was projected. */

typedef struct {
  const uint16_t *members;
  uint16_t count, observation;
  uint8_t label, second;
} flow_budget_component_t;

/* Avoid a census when the ordinary worklist has little local work. */
enum { FLOW_BUDGET_COMPONENT_MIN = 4 };

/* The scheduler activated this component with at least one pending
 * ingress. Fold its alternatives once, retaining the existing lattice. */
static inline SHELL_NONNULL(1, 2) shell_budget_two_t
    flow_budget_two_ingress(const flow_scheduled_work_t *work,
                            const shell_budget_two_t *in) {
  shell_budget_two_t joined = in[work->work.pending[0]];
  for (uint16_t j = 1; j < work->work.count; ++j)
    shell_budget_two_merge(&joined, in[work->work.pending[j]]);
  return joined;
}

/* Called only on entry. Small components and components whose local
 * labels already exceed the bound use the exact point worklist.
 * NULL incoming selects the one-target bound. Otherwise pair_exit
 * receives the transferred history when a compatible pair was found. */
static inline SHELL_NONNULL(1, 2) flow_budget_component_t
    flow_budget_project_component(const flow_scheduled_work_t *work,
                                  const uint8_t *labels,
                                  const uint16_t *offsets,
                                  const shell_budget_two_t *incoming,
                                  shell_budget_two_t *pair_exit) {
  const shell_flow_components_t *index = work->components;
  uint16_t c = work->component;
  uint16_t begin = index->offsets[c], end = index->offsets[c + 1u];
  if (end - begin < FLOW_BUDGET_COMPONENT_MIN)
    return (flow_budget_component_t){0};
  uint16_t observation = SHELL_FLOW_NO_POINT;
  uint8_t label = 0, second = 0;
  for (uint16_t j = begin; j < end; ++j) {
    flow_observation_range_t span =
        flow_observation_range(offsets, index->points[j]);
    for (uint16_t k = span.first; k < span.end; ++k) {
      uint8_t current = labels[k];
      if (!current)
        continue;
      if (!label) {
        label = current;
        observation = k;
      } else if (current == label) {
        observation = SHELL_FLOW_NO_POINT;
      } else if (!incoming || (second && current != second)) {
        return (flow_budget_component_t){0};
      } else if (!second) {
        /* If these two labels can exceed a possible ingress, use the
         * exact walk to identify where that crossing actually occurs. */
        *pair_exit = flow_budget_two_ingress(work, incoming);
        if (!shell_budget_two_visit(pair_exit, label) ||
            !shell_budget_two_visit(pair_exit, current))
          return (flow_budget_component_t){0};
        second = current;
      }
    }
  }
  return (flow_budget_component_t){.members = index->points + begin,
                                   .count = (uint16_t)(end - begin),
                                   .observation = observation,
                                   .label = label,
                                   .second = second};
}

/* The common scheduler has already collected every reached ingress of
 * this component. In an SCC any ingress can reach an observation
 * and then any exit. Repetition of the same label is idempotent. Joining means
 * alternative histories, never combining their labels. Paths that skip an
 * observation cannot have a greater count than paths that visit every label.
 * Two distinct local labels can both be visited, in the chosen order, before
 * reaching any exit; the exact worklist is retained if adding them fails. */
static inline SHELL_NONNULL(1, 2, 4, 5) bool flow_budget_one_sparse(
    const shell_flow_graph_t *graph, flow_scheduled_work_t *work,
    flow_budget_component_t component, uint8_t *in, uint16_t *witness,
    const shell_flow_edge_cuts_t *resets) {
  uint8_t joined = in[work->work.pending[0]];
  for (uint16_t j = 1; j < work->work.count; ++j)
    flow_one_join(&joined, in[work->work.pending[j]]);
  if (!flow_one_visit(&joined, component.label)) {
    /* With more than one observation, only the point walk identifies a
     * feasible first encounter with that label. */
    if (component.observation == SHELL_FLOW_NO_POINT)
      return false;
    *witness = component.observation;
    return true;
  }
  /* Component zero is a sink in the existing reverse topological
   * numbering. Its observation can still witness a violation. */
  if (work->component)
    for (uint16_t j = 0; j < component.count; ++j)
      flow_budget_one_successors(graph, component.members[j], joined, in, work,
                                 work->components, resets);
  /* No cross-component edge can enqueue this component again. */
  work->work.count = 0;
  *witness = SHELL_FLOW_NO_POINT;
  return true;
}

/* With reset edges, every scheduled point represents an originally
 * reachable prefix. Starting with empty evidence is safe: extending
 * back to the last reset can only add distinct keys. */
static SHELL_NONNULL(1) void flow_distinct_work_start(
    flow_scheduled_work_t *work, uint16_t n, uint16_t start,
    const shell_flow_components_t *index, const shell_flow_edge_cuts_t *resets,
    uint8_t *single, shell_flow_point_set_t *seen) {
  if (!resets || !index) {
    flow_scheduled_work_start(work, n, start, index);
    if (single)
      single[start] = FLOW_ONE_EMPTY;
    if (seen)
      shell_flow_point_insert(seen, start);
    return;
  }
  flow_scheduled_work_reset(work, n, index, false);
  for (uint16_t j = 0; j < index->offsets[index->count]; ++j) {
    uint16_t at = index->points[j];
    flow_scheduled_queue(work, at);
    if (single)
      single[at] = FLOW_ONE_EMPTY;
    if (seen)
      shell_flow_point_insert(seen, at);
  }
}

static inline SHELL_NONNULL(1, 4) uint16_t
    flow_label_conflict_work(const shell_flow_graph_t *graph,
                             const shell_flow_components_t *index,
                             uint16_t start, const uint8_t *labels,
                             const uint16_t *offsets,
                             const shell_flow_edge_cuts_t *resets) {
  uint8_t in[SHELL_FLOW_MAX_POINTS];
  flow_scheduled_work_t work;
  memset(in, 0, graph->point_count * sizeof(*in));
  flow_distinct_work_start(&work, graph->point_count, start, index, resets, in,
                           NULL);
  uint16_t id;
  if (!index) {
    while (work.work.count) {
      id = flow_label_pop(&work.work);
      uint16_t witness =
          flow_label_one_step(graph, id, labels, offsets, in, &work, resets);
      if (witness != SHELL_FLOW_NO_POINT)
        return witness;
    }
  } else {
    while (flow_scheduled_ready(&work)) {
      flow_budget_component_t component =
          flow_budget_project_component(&work, labels, offsets, NULL, NULL);
      if (component.count &&
          flow_budget_one_sparse(graph, &work, component, in, &id, resets)) {
        if (id != SHELL_FLOW_NO_POINT)
          return id;
        continue;
      }
      do {
        id = flow_label_pop(&work.work);
        uint16_t witness =
            flow_label_one_step(graph, id, labels, offsets, in, &work, resets);
        if (witness != SHELL_FLOW_NO_POINT)
          return witness;
      } while (work.work.count);
    }
  }
  return SHELL_FLOW_NO_POINT;
}

uint16_t shell_flow_label_conflict(const shell_flow_graph_t *graph,
                                   uint16_t start, const uint8_t *labels) {
  return flow_label_conflict_work(graph, NULL, start, labels, NULL, NULL);
}

uint16_t
shell_flow_label_conflict_components(const shell_flow_graph_t *graph,
                                     const shell_flow_components_t *index,
                                     uint16_t start, const uint8_t *labels) {
  return flow_label_conflict_work(graph, index, start, labels, NULL, NULL);
}

static inline SHELL_NONNULL(1, 2, 3) uint16_t
    flow_label_conflict_ordered(const shell_flow_graph_t *graph,
                                const shell_flow_order_t *order,
                                const uint8_t *labels, const uint16_t *offsets,
                                const shell_flow_edge_cuts_t *resets) {
  uint8_t in[SHELL_FLOW_MAX_POINTS];
  memset(in, 0, graph->point_count * sizeof(*in));
  /* The order already excludes unreachable points. Propagate only
   * nonempty histories rather than carrying reachability a second time. */
  for (uint16_t j = 0; j < order->count; ++j) {
    uint16_t id = order->points[j];
    uint16_t witness =
        flow_label_one_step(graph, id, labels, offsets, in, NULL, resets);
    if (witness != SHELL_FLOW_NO_POINT)
      return witness;
  }
  return SHELL_FLOW_NO_POINT;
}

uint16_t shell_flow_label_conflict_ordered(const shell_flow_graph_t *graph,
                                           const shell_flow_order_t *order,
                                           const uint8_t *labels) {
  return flow_label_conflict_ordered(graph, order, labels, NULL, NULL);
}

static inline SHELL_NONNULL(1, 2) bool flow_budget_join(
    shell_budget_two_t *in, shell_flow_point_set_t *seen, uint16_t at,
    shell_budget_two_t history) {
  if (shell_flow_point_contains(seen, at))
    return shell_budget_two_merge(&in[at], history);
  /* First arrival has no prior history to join, including when this
   * arrival is an empty but reachable path. */
  shell_flow_point_insert(seen, at);
  in[at] = history;
  return true;
}

static inline SHELL_NONNULL(1, 4, 5, 6) void flow_budget_two_successors(
    const shell_flow_graph_t *graph, uint16_t id, shell_budget_two_t history,
    shell_budget_two_t *in, shell_flow_point_set_t *seen,
    flow_scheduled_work_t *work, const shell_flow_components_t *exit_index,
    const shell_flow_edge_cuts_t *resets) {
  shell_flow_adjacency_t next = flow_retained_outgoing(graph, id, resets);
  for (uint16_t e = 0; e < next.count; ++e) {
    uint16_t to = next.points[e];
    if (exit_index && exit_index->component[to] == work->component)
      continue;
    if (flow_budget_join(in, seen, to, history))
      flow_scheduled_queue(work, to);
  }
}

static inline SHELL_NONNULL(1, 2) uint16_t
    flow_two_visit_range(shell_budget_two_t *history, const uint8_t *labels,
                         const uint16_t *offsets, uint16_t point) {
  flow_observation_range_t span = flow_observation_range(offsets, point);
  for (uint16_t k = span.first; k < span.end; ++k)
    if (!shell_budget_two_visit(history, labels[k]))
      return k;
  return SHELL_FLOW_NO_POINT;
}

static inline SHELL_NONNULL(1, 3, 5, 6, 7) uint16_t
    flow_label_two_step(const shell_flow_graph_t *graph, uint16_t id,
                        const uint8_t *labels, const uint16_t *offsets,
                        shell_budget_two_t *in, shell_flow_point_set_t *seen,
                        flow_scheduled_work_t *work,
                        const shell_flow_edge_cuts_t *resets) {
  shell_budget_two_t history = in[id];
  uint16_t witness = flow_two_visit_range(&history, labels, offsets, id);
  if (witness == SHELL_FLOW_NO_POINT)
    flow_budget_two_successors(graph, id, history, in, seen, work, NULL,
                               resets);
  return witness;
}

uint16_t shell_flow_label_third_distinct(const shell_flow_graph_t *graph,
                                         uint16_t start,
                                         const uint8_t *labels) {
  shell_budget_two_t in[SHELL_FLOW_MAX_POINTS];
  memset(in, 0, graph->point_count * sizeof(*in));
  shell_flow_point_set_t seen;
  memset(seen.bits, 0, (graph->point_count + 7u) / 8u);
  shell_flow_point_insert(&seen, start);
  flow_scheduled_work_t work;
  flow_scheduled_work_start(&work, graph->point_count, start, NULL);
  while (work.work.count) {
    uint16_t id = flow_label_pop(&work.work);
    uint16_t witness =
        flow_label_two_step(graph, id, labels, NULL, in, &seen, &work, NULL);
    if (witness != SHELL_FLOW_NO_POINT)
      return witness;
  }
  return SHELL_FLOW_NO_POINT;
}

static inline SHELL_NONNULL(1, 2, 3) uint16_t
    flow_label_third_distinct_ordered(const shell_flow_graph_t *graph,
                                      const shell_flow_order_t *order,
                                      const uint8_t *labels,
                                      const uint16_t *offsets,
                                      const shell_flow_edge_cuts_t *resets) {
  shell_budget_two_t in[SHELL_FLOW_MAX_POINTS];
  memset(in, 0, graph->point_count * sizeof(*in));
  for (uint16_t j = 0; j < order->count; ++j) {
    uint16_t id = order->points[j];
    shell_budget_two_t history = in[id];
    uint16_t witness = flow_two_visit_range(&history, labels, offsets, id);
    if (witness != SHELL_FLOW_NO_POINT)
      return witness;
    /* Every nonempty history supplies a singleton subset, including
     * histories already containing a pair. */
    if (!history.singles.a)
      continue;
    shell_flow_adjacency_t next = flow_retained_outgoing(graph, id, resets);
    for (uint16_t e = 0; e < next.count; ++e)
      shell_budget_two_merge(&in[next.points[e]], history);
  }
  return SHELL_FLOW_NO_POINT;
}

uint16_t
shell_flow_label_third_distinct_ordered(const shell_flow_graph_t *graph,
                                        const shell_flow_order_t *order,
                                        const uint8_t *labels) {
  return flow_label_third_distinct_ordered(graph, order, labels, NULL, NULL);
}

static inline SHELL_NONNULL(1, 2, 4, 5, 6) bool flow_budget_two_sparse(
    const shell_flow_graph_t *graph, flow_scheduled_work_t *work,
    flow_budget_component_t component, shell_budget_two_t *in,
    shell_flow_point_set_t *seen, uint16_t *witness,
    const shell_budget_two_t *pair_exit, const shell_flow_edge_cuts_t *resets) {
  shell_budget_two_t joined;
  if (component.second)
    joined = *pair_exit;
  else {
    joined = flow_budget_two_ingress(work, in);
    if (!shell_budget_two_visit(&joined, component.label)) {
      if (component.observation == SHELL_FLOW_NO_POINT)
        return false;
      *witness = component.observation;
      return true;
    }
  }
  /* Component zero is a sink in the existing reverse topological
   * numbering. Its observation can still witness a violation. */
  if (work->component)
    for (uint16_t j = 0; j < component.count; ++j)
      flow_budget_two_successors(graph, component.members[j], joined, in, seen,
                                 work, work->components, resets);
  work->work.count = 0;
  *witness = SHELL_FLOW_NO_POINT;
  return true;
}

static inline SHELL_NONNULL(1, 2, 4) uint16_t
    flow_label_third_distinct_components(const shell_flow_graph_t *graph,
                                         const shell_flow_components_t *index,
                                         uint16_t start, const uint8_t *labels,
                                         const uint16_t *offsets,
                                         const shell_flow_edge_cuts_t *resets) {
  shell_budget_two_t in[SHELL_FLOW_MAX_POINTS];
  memset(in, 0, graph->point_count * sizeof(*in));
  shell_flow_point_set_t seen;
  memset(seen.bits, 0, (graph->point_count + 7u) / 8u);
  flow_scheduled_work_t work;
  flow_distinct_work_start(&work, graph->point_count, start, index, resets,
                           NULL, &seen);
  while (flow_scheduled_ready(&work)) {
    shell_budget_two_t pair_exit;
    flow_budget_component_t component =
        flow_budget_project_component(&work, labels, offsets, in, &pair_exit);
    uint16_t witness;
    if (component.count &&
        flow_budget_two_sparse(graph, &work, component, in, &seen, &witness,
                               &pair_exit, resets)) {
      if (witness != SHELL_FLOW_NO_POINT)
        return witness;
      continue;
    }
    do {
      uint16_t at = flow_label_pop(&work.work);
      witness = flow_label_two_step(graph, at, labels, offsets, in, &seen,
                                    &work, resets);
      if (witness != SHELL_FLOW_NO_POINT)
        return witness;
    } while (work.work.count);
  }
  return SHELL_FLOW_NO_POINT;
}

uint16_t shell_flow_label_third_distinct_components(
    const shell_flow_graph_t *graph, const shell_flow_components_t *index,
    uint16_t start, const uint8_t *labels) {
  return flow_label_third_distinct_components(graph, index, start, labels, NULL,
                                              NULL);
}

/* A scheduled point transfers only alternatives that actually reached
 * it. Empty histories propagate through a cyclic worklist at least once
 * so that a later label can start the first nonempty history. */
static SHELL_NONNULL(1, 3, 5) uint16_t
    flow_label_three_step(const shell_flow_graph_t *graph, uint16_t at,
                          const uint8_t *labels, const uint16_t *offsets,
                          shell_budget_three_t *incoming,
                          flow_scheduled_work_t *work,
                          shell_flow_point_set_t *seen,
                          const shell_flow_edge_cuts_t *resets) {
  shell_budget_three_t history = incoming[at];
  flow_observation_range_t span = flow_observation_range(offsets, at);
  for (uint16_t j = span.first; j < span.end; ++j)
    if (!shell_budget_three_visit(&history, labels[j]))
      return j;
  if (!history.singles[0] && !work)
    return SHELL_FLOW_NO_POINT;
  shell_flow_adjacency_t next = flow_retained_outgoing(graph, at, resets);
  for (uint16_t j = 0; j < next.count; ++j) {
    uint16_t to = next.points[j];
    bool changed = shell_budget_three_merge(&incoming[to], &history);
    if (work && (changed || !shell_flow_point_contains(seen, to))) {
      shell_flow_point_insert(seen, to);
      flow_scheduled_queue(work, to);
    }
  }
  return SHELL_FLOW_NO_POINT;
}

static SHELL_NONNULL(1, 2, 4) uint16_t
    flow_label_fourth_distinct(const shell_flow_graph_t *graph,
                               const shell_flow_schedule_t *schedule,
                               uint16_t start, const uint8_t *labels,
                               const uint16_t *offsets,
                               const shell_flow_edge_cuts_t *resets) {
  shell_budget_three_t incoming[SHELL_FLOW_MAX_POINTS];
  memset(incoming, 0, graph->point_count * sizeof(*incoming));
  if (schedule->acyclic) {
    const shell_flow_order_t *order = &schedule->order;
    for (uint16_t j = 0; j < order->count; ++j) {
      uint16_t witness =
          flow_label_three_step(graph, order->points[j], labels, offsets,
                                incoming, NULL, NULL, resets);
      if (witness != SHELL_FLOW_NO_POINT)
        return witness;
    }
  } else {
    shell_flow_point_set_t seen = {0};
    flow_scheduled_work_t work;
    flow_distinct_work_start(&work, graph->point_count, start,
                             &schedule->components, resets, NULL, &seen);
    uint16_t at;
    while ((at = flow_scheduled_next(&work)) != SHELL_FLOW_NO_POINT) {
      uint16_t witness = flow_label_three_step(graph, at, labels, offsets,
                                               incoming, &work, &seen, resets);
      if (witness != SHELL_FLOW_NO_POINT)
        return witness;
    }
  }
  return SHELL_FLOW_NO_POINT;
}

uint16_t shell_flow_label_fourth_distinct(const shell_flow_graph_t *graph,
                                          const shell_flow_schedule_t *schedule,
                                          uint16_t start,
                                          const uint8_t *labels) {
  return flow_label_fourth_distinct(graph, schedule, start, labels, NULL, NULL);
}

uint16_t shell_flow_sparse_distinct_limit(const shell_flow_graph_t *graph,
                                          const shell_flow_schedule_t *schedule,
                                          uint16_t start,
                                          const uint16_t *offsets,
                                          const uint8_t *labels,
                                          uint8_t limit) {
  return shell_flow_sparse_distinct_limit_on_schedule(
      graph, schedule, start, NULL, offsets, labels, limit);
}

uint16_t shell_flow_sparse_distinct_limit_on_schedule(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    uint16_t start, const shell_flow_edge_cuts_t *resets,
    const uint16_t *offsets, const uint8_t *labels, uint8_t limit) {
  if (limit == 1)
    return schedule->acyclic
               ? flow_label_conflict_ordered(graph, &schedule->order, labels,
                                             offsets, resets)
               : flow_label_conflict_work(graph, &schedule->components, start,
                                          labels, offsets, resets);
  if (limit == 3)
    return flow_label_fourth_distinct(graph, schedule, start, labels, offsets,
                                      resets);
  return schedule->acyclic
             ? flow_label_third_distinct_ordered(graph, &schedule->order,
                                                 labels, offsets, resets)
             : flow_label_third_distinct_components(
                   graph, &schedule->components, start, labels, offsets,
                   resets);
}

/* Small label universes keep the single-plane fast path. For wide
 * universes, bits never observed anywhere in the graph cannot witness
 * a bypass, even if they occur at a stop. A single census serves all
 * traversal modes. Including observations outside a scheduled closure
 * can cost work but cannot admit them into that closure. */
enum { FLOW_EXIT_PLANES = (UINT8_MAX + 63u) / 64u };
_Static_assert(FLOW_EXIT_PLANES ==
                   sizeof(((shell_flow_observed_label_planes_t *)0)->bits) /
                       sizeof(uint64_t),
               "observed plane layout covers every byte label");

void shell_flow_observed_label_planes(const uint8_t *labels, uint16_t count,
                                      shell_flow_observed_label_planes_t *out) {
  *out = (shell_flow_observed_label_planes_t){0};
  for (uint16_t j = 0; j < count; ++j) {
    unsigned label = labels[j];
    if (label) {
      unsigned lane = label - 1u;
      out->bits[lane / 64u] |= UINT64_C(1) << (lane % 64u);
    }
  }
}

/* Shared by both directions of label transfer. Return an observation
 * slot instead of collapsing co-located but different labels. */
static inline SHELL_NONNULL(1) uint16_t
    flow_matching_observation(const uint8_t *observe, const uint16_t *offsets,
                              uint16_t point, uint64_t routes, unsigned base) {
  if (!routes)
    return SHELL_FLOW_NO_POINT;
  flow_observation_range_t span = flow_observation_range(offsets, point);
  for (uint16_t j = span.first; j < span.end; ++j)
    if (routes & shell_flow_label_bit(observe[j], base))
      return j;
  return SHELL_FLOW_NO_POINT;
}

typedef struct {
  const uint8_t *labels;
  const uint64_t *masks;
  const shell_flow_edge_mask_t *edges;
  uint64_t observed; /* Exact one-plane census for mask exit queries. */
  const shell_flow_graph_t *owners;
  const shell_flow_point_set_t *selected;
  const shell_flow_point_set_t *clear_all;
  const shell_flow_point_set_t *stop_after;
  const uint64_t *const *transitions;
  uint64_t (*transfer)(void *context, uint16_t point, uint64_t incoming);
  void *transfer_context;
  uint64_t *arrived; /* Borrowed input delta for mapped cyclic flow. */
  uint64_t *emitted; /* Borrowed scratch only for mapped cyclic flow. */
} flow_barrier_view_t;

static inline uint64_t flow_stop_mask(flow_barrier_view_t stop, uint16_t point,
                                      unsigned base) {
  if (stop.clear_all && shell_flow_point_contains(stop.clear_all, point))
    return UINT64_MAX;
  if (stop.labels)
    return shell_flow_label_bit(stop.labels[point], base);
  if (!stop.masks)
    return 0;
  if (!stop.owners)
    return stop.masks[point];
  return shell_flow_point_contains(stop.selected, point)
             ? stop.masks[stop.owners->points[point].owner]
             : 0;
}

static inline SHELL_NONNULL(1, 2, 3, 4) uint16_t
    flow_label_exit_ordered(const shell_flow_graph_t *graph,
                            const shell_flow_order_t *order,
                            const shell_flow_point_set_t *exits,
                            const uint8_t *observe, flow_barrier_view_t stop,
                            uint8_t label_count, const uint16_t *offsets,
                            bool after_stop, unsigned first) {
  shell_flow_observed_label_planes_t planes;
  if (!stop.masks && label_count > 64u)
    shell_flow_observed_label_planes(
        observe, offsets ? offsets[graph->point_count] : graph->point_count,
        &planes);
  for (unsigned base = first; base <= label_count; base += 64u) {
    uint64_t exits_mask = stop.masks ? stop.observed
                          : label_count <= 64u
                              ? shell_flow_label_plane(1u, label_count)
                              : planes.bits[(base - 1u) / 64u];
    if (!exits_mask)
      continue;
    uint64_t before[SHELL_FLOW_MAX_POINTS];
    for (uint16_t j = order->count; j; --j) {
      uint16_t id = order->points[j - 1u];
      uint64_t routes = 0;
      if (shell_flow_point_contains(exits, id)) {
        routes = exits_mask;
      } else {
        shell_flow_adjacency_t next = shell_flow_outgoing(graph, id);
        for (uint16_t e = 0; e < next.count; ++e)
          routes |= before[next.points[e]];
      }
      uint64_t before_stop = routes & ~flow_stop_mask(stop, id, base);
      uint16_t witness = flow_matching_observation(
          observe, offsets, id, after_stop ? routes : before_stop, base);
      if (witness != SHELL_FLOW_NO_POINT)
        return witness;
      before[id] = before_stop;
    }
  }
  return SHELL_FLOW_NO_POINT;
}

uint16_t shell_flow_label_exit_bypass_ordered(
    const shell_flow_graph_t *graph, const shell_flow_order_t *order,
    const shell_flow_point_set_t *exits, const uint8_t *observe,
    const uint8_t *stop, uint8_t label_count) {
  return flow_label_exit_ordered(graph, order, exits, observe,
                                 (flow_barrier_view_t){.labels = stop},
                                 label_count, NULL, false, 1);
}

/* A scheduled reverse walk excludes predecessors outside the original
 * forward closure. Without a component index all graph points participate. */
static SHELL_NONNULL(1, 2, 4, 5) uint16_t flow_label_exit_worklist(
    const shell_flow_graph_t *graph, const shell_flow_reverse_t *reverse,
    const shell_flow_components_t *index, const shell_flow_point_set_t *exits,
    const uint8_t *observe, flow_barrier_view_t stop, uint8_t label_count,
    const uint16_t *offsets, bool after_stop, unsigned first) {
  uint16_t n = graph->point_count;
  shell_flow_observed_label_planes_t planes;
  if (!stop.masks && label_count > 64u)
    shell_flow_observed_label_planes(
        observe, offsets ? offsets[graph->point_count] : graph->point_count,
        &planes);
  for (unsigned base = first; base <= label_count; base += 64u) {
    uint64_t exits_mask = stop.masks ? stop.observed
                          : label_count <= 64u
                              ? shell_flow_label_plane(1u, label_count)
                              : planes.bits[(base - 1u) / 64u];
    if (!exits_mask)
      continue;
    uint64_t state[SHELL_FLOW_MAX_POINTS];
    flow_scheduled_work_t work;
    memset(state, 0, n * sizeof(*state));
    flow_scheduled_work_reset(&work, n, index, true);
    /* Most scripts have very few completions. Visit only the set bits
     * in their bitmap, retaining the flat walk's ascending seed order. */
    unsigned bytes = (n + 7u) / 8u, tail = n % 8u;
    for (unsigned byte = 0; byte < bytes; ++byte) {
      for (unsigned bits = flow_live_bits(exits, byte, bytes, tail); bits;
           bits &= bits - 1u) {
        unsigned at = byte * 8u + shell_ctz32(bits);
        if (index && index->component[at] == SHELL_FLOW_NO_POINT)
          continue;
        if (after_stop) {
          uint16_t witness =
              flow_matching_observation(observe, offsets, at, exits_mask, base);
          if (witness != SHELL_FLOW_NO_POINT)
            return witness;
        }
        uint64_t seed = exits_mask & ~flow_stop_mask(stop, (uint16_t)at, base);
        if (seed) {
          state[at] = seed;
          flow_scheduled_queue(&work, (uint16_t)at);
        }
      }
    }
    uint16_t id;
    while ((id = flow_scheduled_next(&work)) != SHELL_FLOW_NO_POINT) {
      uint64_t routes = state[id];
      if (!after_stop) {
        uint16_t witness =
            flow_matching_observation(observe, offsets, id, routes, base);
        if (witness != SHELL_FLOW_NO_POINT)
          return witness;
      }
      shell_flow_adjacency_t pred = shell_flow_incoming(reverse, id);
      for (uint16_t e = 0; e < pred.count; ++e) {
        uint16_t from = pred.points[e];
        if (index && index->component[from] == SHELL_FLOW_NO_POINT)
          continue;
        if (after_stop) {
          uint16_t witness =
              flow_matching_observation(observe, offsets, from, routes, base);
          if (witness != SHELL_FLOW_NO_POINT)
            return witness;
        }
        uint64_t added =
            routes & ~state[from] & ~flow_stop_mask(stop, from, base);
        if (added) {
          state[from] |= added;
          flow_scheduled_queue(&work, from);
        }
      }
    }
  }
  return SHELL_FLOW_NO_POINT;
}

uint16_t shell_flow_label_exit_bypass(const shell_flow_graph_t *graph,
                                      const shell_flow_reverse_t *reverse,
                                      const shell_flow_point_set_t *exits,
                                      const uint8_t *observe,
                                      const uint8_t *stop,
                                      uint8_t label_count) {
  return flow_label_exit_worklist(graph, reverse, NULL, exits, observe,
                                  (flow_barrier_view_t){.labels = stop},
                                  label_count, NULL, false, 1);
}

uint16_t shell_flow_label_exit_bypass_components(
    const shell_flow_graph_t *graph, const shell_flow_reverse_t *reverse,
    const shell_flow_components_t *index, const shell_flow_point_set_t *exits,
    const uint8_t *observe, const uint8_t *stop, uint8_t label_count) {
  return flow_label_exit_worklist(graph, reverse, index, exits, observe,
                                  (flow_barrier_view_t){.labels = stop},
                                  label_count, NULL, false, 1);
}

uint16_t shell_flow_sparse_label_exit_bypass(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const shell_flow_reverse_t *reverse, const shell_flow_point_set_t *exits,
    const uint16_t *offsets, const uint8_t *observe, const uint8_t *stop,
    uint8_t label_count) {
  return schedule->acyclic
             ? flow_label_exit_ordered(graph, &schedule->order, exits, observe,
                                       (flow_barrier_view_t){.labels = stop},
                                       label_count, offsets, false, 1)
             : flow_label_exit_worklist(graph, reverse, &schedule->components,
                                        exits, observe,
                                        (flow_barrier_view_t){.labels = stop},
                                        label_count, offsets, false, 1);
}

static SHELL_NONNULL(1, 2, 4, 6) uint16_t flow_mask_exit_projected(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const shell_flow_reverse_t *reverse, const shell_flow_point_set_t *exits,
    const uint16_t *offsets, const uint8_t *observe, flow_barrier_view_t view,
    uint8_t first_label, bool after_stop) {
  if (!view.observed)
    return SHELL_FLOW_NO_POINT;
  return schedule->acyclic
             ? flow_label_exit_ordered(graph, &schedule->order, exits, observe,
                                       view, first_label, offsets, after_stop,
                                       first_label)
             : flow_label_exit_worklist(graph, reverse, &schedule->components,
                                        exits, observe, view, first_label,
                                        offsets, after_stop, first_label);
}

uint16_t shell_flow_mask_exit_observed(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const shell_flow_reverse_t *reverse, const shell_flow_point_set_t *exits,
    const uint16_t *offsets, const uint8_t *observe, const uint64_t *stop,
    uint8_t first_label, uint64_t observed, bool after_stop) {
  return flow_mask_exit_projected(
      graph, schedule, reverse, exits, offsets, observe,
      (flow_barrier_view_t){.masks = stop, .observed = observed}, first_label,
      after_stop);
}

uint16_t shell_flow_owner_mask_exit_observed(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const shell_flow_reverse_t *reverse, const shell_flow_point_set_t *exits,
    const uint16_t *offsets, const uint8_t *observe,
    const shell_flow_point_set_t *selected, const uint64_t *owner_masks,
    uint8_t first_label, uint64_t observed, bool after_stop) {
  return flow_mask_exit_projected(graph, schedule, reverse, exits, offsets,
                                  observe,
                                  (flow_barrier_view_t){.masks = owner_masks,
                                                        .observed = observed,
                                                        .owners = graph,
                                                        .selected = selected},
                                  first_label, after_stop);
}

static SHELL_NONNULL(1, 2, 4, 6, 7) uint16_t
    flow_mask_exit(const shell_flow_graph_t *graph,
                   const shell_flow_schedule_t *schedule,
                   const shell_flow_reverse_t *reverse,
                   const shell_flow_point_set_t *exits, const uint16_t *offsets,
                   const uint8_t *observe, const uint64_t *stop,
                   uint8_t first_label, uint8_t label_count, bool after_stop) {
  shell_flow_observed_label_planes_t planes;
  shell_flow_observed_label_planes(
      observe, offsets ? offsets[graph->point_count] : graph->point_count,
      &planes);
  return shell_flow_mask_exit_observed(
      graph, schedule, reverse, exits, offsets, observe, stop, first_label,
      planes.bits[(first_label - 1u) / 64u] &
          shell_flow_label_plane(first_label, label_count),
      after_stop);
}

uint16_t shell_flow_sparse_mask_exit_bypass(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const shell_flow_reverse_t *reverse, const shell_flow_point_set_t *exits,
    const uint16_t *offsets, const uint8_t *observe, const uint64_t *stop,
    uint8_t first_label, uint8_t label_count) {
  return flow_mask_exit(graph, schedule, reverse, exits, offsets, observe, stop,
                        first_label, label_count, false);
}

uint16_t shell_flow_mask_exit_after_stop(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const shell_flow_reverse_t *reverse, const shell_flow_point_set_t *exits,
    const uint16_t *offsets, const uint8_t *observe, const uint64_t *stop,
    uint8_t first_label, uint8_t label_count) {
  return flow_mask_exit(graph, schedule, reverse, exits, offsets, observe, stop,
                        first_label, label_count, true);
}

uint16_t shell_flow_label_exit_after_stop(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const shell_flow_reverse_t *reverse, const shell_flow_point_set_t *exits,
    const uint8_t *observe, const uint8_t *stop, uint8_t label_count) {
  return schedule && schedule->acyclic
             ? flow_label_exit_ordered(graph, &schedule->order, exits, observe,
                                       (flow_barrier_view_t){.labels = stop},
                                       label_count, NULL, true, 1)
             : flow_label_exit_worklist(
                   graph, reverse, schedule ? &schedule->components : NULL,
                   exits, observe, (flow_barrier_view_t){.labels = stop},
                   label_count, NULL, true, 1);
}

static inline uint64_t flow_label_transfer(uint64_t before, uint64_t seed,
                                           flow_barrier_view_t barrier,
                                           uint16_t at, uint8_t base) {
  uint64_t bits = before | seed;
  if (barrier.transitions && barrier.transitions[at]) {
    const uint64_t *rows = barrier.transitions[at];
    uint64_t output = 0;
    for (; bits; bits &= bits - 1u)
      output |= rows[shell_ctz64(bits)];
    bits = output;
  } else if (bits && barrier.transfer) {
    bits = barrier.transfer(barrier.transfer_context, at, bits);
  }
  return bits & ~flow_stop_mask(barrier, at, base);
}

static inline uint64_t flow_label_edge_transfer(flow_barrier_view_t barrier,
                                                uint16_t at, uint16_t edge,
                                                uint64_t bits) {
  if (barrier.stop_after && shell_flow_point_contains(barrier.stop_after, at))
    return 0u;
  return barrier.edges ? bits & ~barrier.edges[at].successor[edge] : bits;
}

typedef struct {
  const uint8_t *labels;
  const uint16_t *offsets;
  const uint64_t *masks;
  uint64_t uniform_mask; /* Nonzero: same observation at every point. */
  uint64_t selected_mask;
  const shell_flow_point_set_t *selected;
  uint16_t point, count; /* Nonzero count: observe only this point. */
} flow_forward_observations_t;

static inline uint16_t flow_forward_observe(flow_forward_observations_t obs,
                                            uint16_t at, uint64_t routes,
                                            unsigned base) {
  if (obs.masks)
    return routes & obs.masks[at] ? at : SHELL_FLOW_NO_POINT;
  if (obs.uniform_mask || obs.selected_mask) {
    uint64_t mask = obs.uniform_mask;
    if (obs.selected_mask && shell_flow_point_contains(obs.selected, at))
      mask |= obs.selected_mask;
    return routes & mask ? at : SHELL_FLOW_NO_POINT;
  }
  if (!obs.count)
    return flow_matching_observation(obs.labels, obs.offsets, at, routes, base);
  if (!routes || at != obs.point)
    return SHELL_FLOW_NO_POINT;
  for (uint16_t j = 0; j < obs.count; ++j)
    if (routes & shell_flow_label_bit(obs.labels[j], base))
      return j;
  return SHELL_FLOW_NO_POINT;
}

static inline SHELL_NONNULL(1, 2, 3) uint16_t flow_label_barrier_ordered(
    const shell_flow_graph_t *graph, const shell_flow_order_t *order,
    const uint64_t *seeds, flow_forward_observations_t observe,
    flow_barrier_view_t barrier, uint8_t first_label) {
  uint64_t incoming[SHELL_FLOW_MAX_POINTS];
  memset(incoming, 0, graph->point_count * sizeof(*incoming));
  for (uint16_t j = 0; j < order->count; ++j) {
    uint16_t id = order->points[j];
    uint64_t bits =
        flow_label_transfer(incoming[id], seeds[id], barrier, id, first_label);
    uint16_t witness = flow_forward_observe(observe, id, bits, first_label);
    if (witness != SHELL_FLOW_NO_POINT ||
        (observe.count && id == observe.point))
      return witness;
    if (!bits)
      continue;
    shell_flow_adjacency_t next = shell_flow_outgoing(graph, id);
    for (uint16_t e = 0; e < next.count; ++e)
      incoming[next.points[e]] |=
          flow_label_edge_transfer(barrier, id, e, bits);
  }
  return SHELL_FLOW_NO_POINT;
}

uint16_t shell_flow_label_barrier_ordered(const shell_flow_graph_t *graph,
                                          const shell_flow_order_t *order,
                                          const uint64_t *seeds,
                                          const uint8_t *observe,
                                          const uint8_t *barrier,
                                          uint8_t first_label) {
  flow_barrier_view_t view = {.labels = barrier};
  return flow_label_barrier_ordered(
      graph, order, seeds, (flow_forward_observations_t){.labels = observe},
      view, first_label);
}

/* Either an ordinary closure or its component index selects the admitted
 * points. The state transition does not depend on how work is scheduled. */
static SHELL_NONNULL(1, 4) uint16_t flow_label_barrier_worklist(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *reached,
    const shell_flow_components_t *index, const uint64_t *seeds,
    flow_forward_observations_t observe, flow_barrier_view_t barrier,
    uint8_t first_label) {
  /* The worklist stores the state after the point barrier, rather than
   * queuing poisoned arrivals only to discard them when the point pops.
   * Static seeds use the same filter. An edge cut applies first. */
  uint16_t target_component = 0;
  bool targeted = index && observe.count;
  if (targeted) {
    target_component = index->component[observe.point];
    if (target_component == SHELL_FLOW_NO_POINT)
      return SHELL_FLOW_NO_POINT;
  }
  uint64_t after[SHELL_FLOW_MAX_POINTS];
  uint16_t n = graph->point_count;
  memset(after, 0, n * sizeof(*after));
  if (barrier.arrived)
    memset(barrier.arrived, 0, n * sizeof(*barrier.arrived));
  if (barrier.emitted)
    memset(barrier.emitted, 0, n * sizeof(*barrier.emitted));
  flow_scheduled_work_t work;
  flow_scheduled_work_reset(&work, n, index, false);
  for (uint16_t id = 0; id < n; ++id) {
    if (!seeds[id] || !(index ? index->component[id] != SHELL_FLOW_NO_POINT
                              : shell_flow_point_contains(reached, id)))
      continue;
    if (targeted && index->component[id] < target_component)
      continue;
    if (barrier.arrived)
      barrier.arrived[id] = seeds[id];
    uint64_t seed = flow_label_transfer(0, seeds[id], barrier, id, first_label);
    if (seed) {
      after[id] = seed;
      flow_scheduled_queue(&work, id);
    }
  }

  uint16_t id;
  while ((id = flow_scheduled_next(&work)) != SHELL_FLOW_NO_POINT) {
    uint64_t bits = after[id];
    if (barrier.emitted) {
      bits &= ~barrier.emitted[id];
      barrier.emitted[id] |= bits;
    }
    uint16_t witness = flow_forward_observe(observe, id, bits, first_label);
    if (witness != SHELL_FLOW_NO_POINT)
      return witness;
    shell_flow_adjacency_t next = shell_flow_outgoing(graph, id);
    for (uint16_t e = 0; e < next.count; ++e) {
      uint16_t to = next.points[e];
      if (targeted && index->component[to] < target_component)
        continue;
      uint64_t carried = flow_label_edge_transfer(barrier, id, e, bits);
      uint64_t added;
      if (barrier.transfer ||
          (barrier.transitions && barrier.transitions[to])) {
        if (barrier.arrived) {
          uint64_t delta = carried & ~barrier.arrived[to];
          barrier.arrived[to] |= carried;
          carried = delta;
          if (!carried)
            continue;
        }
        /* Comparing pre-transition bits with the post-transition set
         * would lose legal state changes on a back edge. */
        added = flow_label_transfer(carried, 0, barrier, to, first_label) &
                ~after[to];
      } else {
        added = carried & ~after[to];
        if (!added)
          continue;
        added &= ~flow_stop_mask(barrier, to, first_label);
      }
      if (added) {
        after[to] |= added;
        flow_scheduled_queue(&work, to);
      }
    }
  }
  return SHELL_FLOW_NO_POINT;
}

uint16_t shell_flow_label_barrier_cut_schedule(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const uint64_t *seeds, const uint8_t *observe,
    const shell_flow_point_set_t *cuts, uint8_t first_label) {
  flow_barrier_view_t barrier = {.clear_all = cuts};
  flow_forward_observations_t selected = {.labels = observe};
  return schedule->acyclic
             ? flow_label_barrier_ordered(graph, &schedule->order, seeds,
                                          selected, barrier, first_label)
             : flow_label_barrier_worklist(graph, NULL, &schedule->components,
                                           seeds, selected, barrier,
                                           first_label);
}

uint16_t shell_flow_label_barrier(const shell_flow_graph_t *graph,
                                  const shell_flow_point_set_t *reached,
                                  const uint64_t *seeds, const uint8_t *observe,
                                  const uint8_t *barrier, uint8_t first_label) {
  flow_barrier_view_t view = {.labels = barrier};
  return flow_label_barrier_worklist(
      graph, reached, NULL, seeds,
      (flow_forward_observations_t){.labels = observe}, view, first_label);
}

uint16_t shell_flow_label_barrier_components(
    const shell_flow_graph_t *graph, const shell_flow_components_t *index,
    const uint64_t *seeds, const uint8_t *observe, const uint8_t *barrier,
    uint8_t first_label) {
  flow_barrier_view_t view = {.labels = barrier};
  return flow_label_barrier_worklist(
      graph, NULL, index, seeds,
      (flow_forward_observations_t){.labels = observe}, view, first_label);
}

static SHELL_NONNULL(1, 2, 3) uint16_t
    label_barrier_observed(const shell_flow_graph_t *graph,
                           const shell_flow_schedule_t *schedule,
                           const uint64_t *seeds,
                           flow_forward_observations_t observe,
                           flow_barrier_view_t barrier, uint8_t first_label) {
  return schedule->acyclic
             ? flow_label_barrier_ordered(graph, &schedule->order, seeds,
                                          observe, barrier, first_label)
             : flow_label_barrier_worklist(graph, NULL, &schedule->components,
                                           seeds, observe, barrier,
                                           first_label);
}

static SHELL_NONNULL(1, 2, 3, 5) uint16_t
    sparse_label_barrier(const shell_flow_graph_t *graph,
                         const shell_flow_schedule_t *schedule,
                         const uint64_t *seeds, const uint16_t *offsets,
                         const uint8_t *observe, flow_barrier_view_t barrier,
                         uint8_t first_label) {
  return label_barrier_observed(
      graph, schedule, seeds,
      (flow_forward_observations_t){.labels = observe, .offsets = offsets},
      barrier, first_label);
}

uint16_t shell_flow_sparse_label_barrier(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const uint64_t *seeds, const uint16_t *offsets, const uint8_t *observe,
    const uint8_t *barrier, uint8_t first_label) {
  flow_barrier_view_t view = {.labels = barrier};
  return sparse_label_barrier(graph, schedule, seeds, offsets, observe, view,
                              first_label);
}

uint16_t shell_flow_sparse_mask_barrier(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const uint64_t *seeds, const uint16_t *offsets, const uint8_t *observe,
    const uint64_t *barrier, uint8_t first_label) {
  flow_barrier_view_t view = {.masks = barrier};
  return sparse_label_barrier(graph, schedule, seeds, offsets, observe, view,
                              first_label);
}

uint16_t shell_flow_mask_barrier_witness(const shell_flow_graph_t *graph,
                                         const shell_flow_schedule_t *schedule,
                                         const uint64_t *seeds,
                                         const uint64_t *observe,
                                         const uint64_t *barrier) {
  return label_barrier_observed(graph, schedule, seeds,
                                (flow_forward_observations_t){.masks = observe},
                                (flow_barrier_view_t){.masks = barrier}, 1u);
}

static SHELL_NONNULL(1, 3, 4, 6, 7, 8) uint16_t
    exact_once_witness(const shell_flow_graph_t *graph, uint16_t start,
                       const shell_flow_schedule_t *schedule,
                       const uint8_t *labels, uint64_t required,
                       const shell_flow_point_set_t *reached,
                       const shell_flow_point_set_t *exits,
                       const shell_flow_point_set_t *completion_live,
                       bool reset_after) {
  if (!required || !shell_flow_point_contains(completion_live, start))
    return SHELL_FLOW_NO_POINT;
  uint64_t seeds[SHELL_FLOW_MAX_POINTS] = {0};
  uint64_t observe[SHELL_FLOW_MAX_POINTS] = {0};
  uint64_t seen_here[SHELL_FLOW_MAX_POINTS] = {0};
  for (uint16_t at = 0; at < graph->point_count; ++at) {
    if (!shell_flow_point_contains(reached, at) ||
        !shell_flow_point_contains(completion_live, at))
      continue;
    seen_here[at] = shell_flow_label_bit(labels[at], 1u) & required;
    if (shell_flow_point_contains(exits, at)) {
      observe[at] = required;
      if (reset_after) {
        shell_flow_adjacency_t next = shell_flow_outgoing(graph, at);
        for (uint16_t e = 0; e < next.count; ++e)
          seeds[next.points[e]] = required;
      }
    }
  }
  /* A still-missing bit reaches an exit only if no visit cleared it. */
  seeds[start] = required;
  flow_barrier_view_t barrier = {.masks = seen_here,
                                 .stop_after = reset_after ? exits : NULL};
  uint16_t witness = label_barrier_observed(
      graph, schedule, seeds, (flow_forward_observations_t){.masks = observe},
      barrier, 1u);
  if (witness != SHELL_FLOW_NO_POINT)
    return witness;
  /* Start each seen label immediately after its observation. A repeat
   * can be on a different node or a positive-length revisit. */
  memset(seeds, 0, graph->point_count * sizeof(*seeds));
  for (uint16_t at = 0; at < graph->point_count; ++at)
    if (seen_here[at] &&
        (!reset_after || !shell_flow_point_contains(exits, at))) {
      shell_flow_adjacency_t next = shell_flow_outgoing(graph, at);
      for (uint16_t e = 0; e < next.count; ++e)
        seeds[next.points[e]] |= seen_here[at];
    }
  barrier.masks = NULL;
  return label_barrier_observed(
      graph, schedule, seeds, (flow_forward_observations_t){.masks = seen_here},
      barrier, 1u);
}

uint16_t
shell_flow_exact_once_witness(const shell_flow_graph_t *graph, uint16_t start,
                              const shell_flow_schedule_t *schedule,
                              const uint8_t *labels, uint64_t required,
                              const shell_flow_point_set_t *reached,
                              const shell_flow_point_set_t *exits,
                              const shell_flow_point_set_t *completion_live) {
  return exact_once_witness(graph, start, schedule, labels, required, reached,
                            exits, completion_live, false);
}

uint16_t shell_flow_exact_once_checkpoint_witness(
    const shell_flow_graph_t *graph, uint16_t start,
    const shell_flow_schedule_t *schedule, const uint8_t *labels,
    uint64_t required, const shell_flow_point_set_t *reached,
    const shell_flow_point_set_t *checkpoints,
    const shell_flow_point_set_t *checkpoint_live) {
  return exact_once_witness(graph, start, schedule, labels, required, reached,
                            checkpoints, checkpoint_live, true);
}

uint16_t shell_flow_state_violation(const shell_flow_graph_t *graph,
                                    const shell_flow_schedule_t *schedule,
                                    uint16_t start, uint64_t initial,
                                    shell_flow_state_observation_t observe,
                                    const uint64_t *const *transitions) {
  if (!initial || !(observe.always | observe.at_selected))
    return SHELL_FLOW_NO_POINT;
  uint64_t seeds[SHELL_FLOW_MAX_POINTS] = {0};
  seeds[start] = initial;
  uint64_t emitted[SHELL_FLOW_MAX_POINTS], arrived[SHELL_FLOW_MAX_POINTS];
  return label_barrier_observed(
      graph, schedule, seeds,
      (flow_forward_observations_t){.uniform_mask = observe.always,
                                    .selected_mask = observe.at_selected,
                                    .selected = observe.selected},
      (flow_barrier_view_t){
          .transitions = transitions, .emitted = emitted, .arrived = arrived},
      1u);
}

uint16_t shell_flow_reversible_state_witness(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    uint16_t start, const uint8_t *events,
    const shell_flow_point_set_t *observations) {
  enum { ENTRY = 1u, CHANGED = 2u };
  static const uint64_t mutate[] = {CHANGED, CHANGED};
  static const uint64_t restore[] = {ENTRY, ENTRY};
  const uint64_t *transitions[SHELL_FLOW_MAX_POINTS] = {0};
  for (uint16_t at = 0; at < graph->point_count; ++at) {
    switch ((shell_flow_reversible_event_t)events[at]) {
    case SHELL_FLOW_REVERSIBLE_IDENTITY:
      break;
    case SHELL_FLOW_REVERSIBLE_RESTORE:
      transitions[at] = restore;
      break;
    case SHELL_FLOW_REVERSIBLE_MUTATE:
    default: /* An unrecognized event cannot establish restoration. */
      transitions[at] = mutate;
      break;
    }
  }
  return shell_flow_state_violation(
      graph, schedule, start, ENTRY,
      (shell_flow_state_observation_t){.at_selected = CHANGED,
                                       .selected = observations},
      transitions);
}

enum { FLOW_STACK_CAP = 62u, FLOW_STACK_POP = 64u };

typedef struct {
  const uint8_t *events;
  uint32_t root, used;
  uint32_t units, limit;
  bool exhausted;
  uint16_t packed[FLOW_STACK_CAP]; /* Parent ID in high byte, top key low. */
  shell_avl_node_t table[FLOW_STACK_CAP];
} flow_retained_stack_t;

static int flow_stack_compare(const void *context, uint32_t i,
                              const void *input) {
  const uint16_t *stack = context;
  return (int)stack[i] - (int)*(const uint16_t *)input;
}

static uint64_t flow_stack_transition(void *context, uint16_t at,
                                      uint64_t incoming) {
  flow_retained_stack_t *stack = context;
  unsigned event = stack->events[at];
  if (!event)
    return incoming;
  const uint64_t invalid = UINT64_C(1) << 63u;
  if (event == FLOW_STACK_POP || event >= FLOW_STACK_POP * 2u ||
      (incoming & invalid))
    return invalid;
  uint64_t out = 0u;
  while (incoming) {
    if (stack->units >= stack->limit) {
      stack->exhausted = true;
      return invalid;
    }
    ++stack->units;
    unsigned state = shell_ctz64(incoming);
    incoming &= incoming - 1u;
    if (event > FLOW_STACK_POP) {
      if (!state ||
          (stack->packed[state - 1u] & 255u) != event - FLOW_STACK_POP)
        return invalid;
      out |= UINT64_C(1) << (stack->packed[state - 1u] >> 8u);
      continue;
    }
    const uint16_t pair = (uint16_t)((state << 8u) | event);
    uint32_t found = 0;
    stack->root = shell_avl_insert(stack->table, stack->root, stack->used + 1u,
                                   FLOW_STACK_CAP, flow_stack_compare,
                                   stack->packed, &pair, &found);
    if (!found)
      return invalid;
    if (found > stack->used)
      stack->packed[stack->used++] = pair;
    out |= UINT64_C(1) << found;
  }
  return out;
}

uint16_t shell_flow_stack_violation_metered(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    uint16_t start, const uint8_t *events,
    const shell_flow_point_set_t *observe, uint32_t limit, uint32_t *units,
    bool *exhausted) {
  uint64_t seeds[SHELL_FLOW_MAX_POINTS] = {0};
  uint64_t emitted[SHELL_FLOW_MAX_POINTS], arrived[SHELL_FLOW_MAX_POINTS];
  seeds[start] = 1u; /* Empty stack shares the ordinary state-zero bit. */
  flow_retained_stack_t stack = {.events = events, .limit = limit};
  uint16_t at = label_barrier_observed(
      graph, schedule, seeds,
      (flow_forward_observations_t){.uniform_mask = UINT64_C(1) << 63u,
                                    .selected_mask = ~UINT64_C(1),
                                    .selected = observe},
      (flow_barrier_view_t){.transfer = flow_stack_transition,
                            .transfer_context = &stack,
                            .emitted = emitted,
                            .arrived = arrived},
      1u);
  *units = stack.units;
  *exhausted = stack.exhausted;
  return at;
}

uint16_t shell_flow_stack_violation(const shell_flow_graph_t *graph,
                                    const shell_flow_schedule_t *schedule,
                                    uint16_t start, const uint8_t *events,
                                    const shell_flow_point_set_t *observe) {
  uint32_t units;
  bool exhausted;
  return shell_flow_stack_violation_metered(
      graph, schedule, start, events, observe, UINT32_MAX, &units, &exhausted);
}

uint16_t shell_flow_sparse_owner_mask_barrier(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const uint64_t *seeds, const uint16_t *offsets, const uint8_t *observe,
    const shell_flow_point_set_t *selected, const uint64_t *owner_masks,
    uint8_t first_label) {
  flow_barrier_view_t view = {
      .masks = owner_masks, .owners = graph, .selected = selected};
  return sparse_label_barrier(graph, schedule, seeds, offsets, observe, view,
                              first_label);
}

uint16_t shell_flow_mask_edge_barrier(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const uint64_t *seeds, const uint16_t *offsets, const uint8_t *observe,
    const shell_flow_edge_mask_t *edge_cut, uint8_t first_label) {
  flow_barrier_view_t view = {.edges = edge_cut};
  return sparse_label_barrier(graph, schedule, seeds, offsets, observe, view,
                              first_label);
}

uint16_t shell_flow_mask_edge_barrier_at(const shell_flow_graph_t *graph,
                                         const shell_flow_schedule_t *schedule,
                                         const uint64_t *seeds, uint16_t target,
                                         const uint8_t *observe,
                                         uint16_t label_count,
                                         const shell_flow_edge_mask_t *edge_cut,
                                         uint8_t first_label) {
  if (!label_count)
    return SHELL_FLOW_NO_POINT;
  return label_barrier_observed(
      graph, schedule, seeds,
      (flow_forward_observations_t){
          .labels = observe, .point = target, .count = label_count},
      (flow_barrier_view_t){.edges = edge_cut}, first_label);
}

typedef struct {
  uint8_t lane[UINT8_MAX + 1u];
  uint8_t seen[UINT8_MAX + 1u];
  unsigned count;
  bool any_key;
} flow_repeat_lanes_t;

static inline SHELL_NONNULL(1) void flow_repeat_register(
    flow_repeat_lanes_t *labels, uint8_t label, unsigned threshold,
    unsigned weight) {
  if (label && !labels->lane[label]) {
    unsigned possible = labels->seen[label] + weight;
    if (possible >= threshold)
      labels->lane[label] = (uint8_t)++labels->count;
    else
      labels->seen[label] = (uint8_t)possible;
  }
}

/* Plane k records a path with at least k+1 occurrences for each
 * active label. Updating high to low prevents counting this point twice.
 * Joining alternate paths uses OR, never addition. */
static inline SHELL_NONNULL(1) bool flow_repeat_advance(uint64_t *history,
                                                        unsigned limit,
                                                        uint64_t own,
                                                        unsigned weight) {
  if (!own || !weight)
    return true;
  if (weight > limit || (history[limit - weight] & own))
    return false;
  unsigned k = limit;
  while (k > weight) {
    --k;
    history[k] |= history[k - weight] & own;
  }
  while (k)
    history[--k] |= own;
  return true;
}

static inline SHELL_NONNULL(1, 2) void flow_repeat_join(uint64_t *to,
                                                        const uint64_t *from,
                                                        unsigned limit) {
  for (unsigned k = 0; k < limit; ++k)
    to[k] |= from[k];
}

/* A dense observation belongs to point p directly. Sparse callers supply
 * the contiguous range for p without adding synthetic CFG points. NULL
 * weights represent unit observations; NULL offsets select the dense form. */
typedef struct {
  uint16_t first[UINT8_MAX + 1u], last[UINT8_MAX + 1u];
} flow_observation_bounds_t;

static inline SHELL_NONNULL(1, 2, 3) void flow_register_observations(
    flow_repeat_lanes_t *lanes, flow_observation_bounds_t *bounds,
    const uint8_t *labels, const uint8_t *weights, const uint16_t *offsets,
    uint16_t point, unsigned threshold, uint16_t rank) {
  flow_observation_range_t span = flow_observation_range(offsets, point);
  for (uint16_t i = span.first; i < span.end; ++i) {
    uint8_t label = labels[i];
    unsigned weight = weights ? weights[i] : 1u;
    if (!label || !weight)
      continue;
    if (!bounds->first[label] || rank < bounds->first[label])
      bounds->first[label] = rank;
    if (rank > bounds->last[label])
      bounds->last[label] = rank;
    flow_repeat_register(lanes, label, threshold, weight);
  }
}

/* Static registration activates only relevant labels. Each bank then
 * retains its complete positive observation interval. A wildcard can
 * contribute at either end of every active bank, including its own. */
static SHELL_NONNULL(1, 2, 3, 4) void flow_attempt_bank_bounds(
    const flow_repeat_lanes_t *lanes, const flow_observation_bounds_t *bounds,
    uint16_t initial[4], uint16_t terminal[4]) {
  for (unsigned label = 1; label <= UINT8_MAX; ++label) {
    unsigned lane = lanes->lane[label];
    if (!lane)
      continue;
    unsigned bank = (lane - 1u) / 64u;
    if (!initial[bank] || bounds->first[label] < initial[bank])
      initial[bank] = bounds->first[label];
    if (bounds->last[label] > terminal[bank])
      terminal[bank] = bounds->last[label];
  }
  unsigned wildcard =
      lanes->any_key ? bounds->first[SHELL_FLOW_ANY_ATTEMPT_KEY] : 0u;
  if (wildcard)
    for (unsigned group = 0; group < (lanes->count + 63u) / 64u; ++group) {
      if (wildcard < initial[group])
        initial[group] = wildcard;
      uint16_t last = bounds->last[SHELL_FLOW_ANY_ATTEMPT_KEY];
      if (last > terminal[group])
        terminal[group] = last;
    }
}

static inline SHELL_NONNULL(1, 2, 6) uint16_t
    flow_crossing_observation(const flow_repeat_lanes_t *lanes,
                              const uint8_t *labels, const uint8_t *weights,
                              const uint16_t *offsets, uint16_t point,
                              uint64_t *history, unsigned base,
                              unsigned limit) {
  flow_observation_range_t span = flow_observation_range(offsets, point);
  for (uint16_t i = span.first; i < span.end; ++i) {
    unsigned remaining = lanes->count - base + 1u;
    uint64_t own = lanes->any_key && labels[i] == SHELL_FLOW_ANY_ATTEMPT_KEY
                       ? UINT64_MAX >> (remaining >= 64u ? 0u : 64u - remaining)
                       : shell_flow_label_bit(lanes->lane[labels[i]], base);
    if (!flow_repeat_advance(history, limit, own, weights ? weights[i] : 1u))
      return i;
  }
  return SHELL_FLOW_NO_POINT;
}

/* A wildcard supplies one possible occurrence of every key, without
 * summing alternative routes. Its own lane handles an otherwise unseen
 * key. Static wildcard count only removes impossible lanes up front. */
static SHELL_NONNULL(1, 2) unsigned flow_key_threshold(
    const shell_flow_graph_t *graph, const uint8_t *labels,
    const uint16_t *offsets, const uint8_t *weights, unsigned limit,
    bool any_key) {
  unsigned minimum = limit + 1u;
  if (any_key)
    for (uint16_t i = 0; minimum > 1u && i < offsets[graph->point_count]; ++i) {
      if (labels[i] != SHELL_FLOW_ANY_ATTEMPT_KEY)
        continue;
      unsigned weight = weights ? weights[i] : 1u;
      minimum -= weight >= minimum ? minimum - 1u : weight;
    }
  return minimum;
}

typedef struct {
  const uint16_t (*point)[2];
  const shell_flow_edge_cuts_t *selected;
  const uint16_t *owner;
} flow_key_cut_view_t;

static inline SHELL_NONNULL(1) uint16_t
    flow_key_cut_at(const shell_flow_graph_t *graph, flow_key_cut_view_t cuts,
                    uint16_t at, unsigned lane) {
  if (cuts.point)
    return cuts.point[at][lane];
  if (!cuts.selected ||
      !shell_flow_point_contains(&cuts.selected->edge[lane], at))
    return 0u;
  uint16_t pair = cuts.owner[graph->points[at].owner];
  /* UINT16_MAX belongs to the independent whole-route cuts. */
  return pair == UINT16_MAX ? 0u : pair;
}

/* Only labels with enough static occurrences can cross a finite attempt
 * limit on a DAG. Process one 64-key group per pass. */
static inline SHELL_NONNULL(1, 2, 3, 5) uint16_t flow_occurrences_ordered(
    const shell_flow_graph_t *graph, const shell_flow_order_t *order,
    const uint8_t *labels, unsigned limit, uint64_t *histories,
    const uint8_t *weights, const uint16_t *offsets, bool any_key,
    const shell_flow_edge_cuts_t *resets, flow_key_cut_view_t key_cuts) {
  flow_repeat_lanes_t lanes = {.any_key = any_key};
  unsigned threshold =
      flow_key_threshold(graph, labels, offsets, weights, limit, any_key);
  flow_observation_bounds_t bounds = {0};
  for (uint16_t j = 0; j < order->count; ++j)
    flow_register_observations(&lanes, &bounds, labels, weights, offsets,
                               order->points[j], threshold, j + 1u);
  uint16_t initial[4] = {0}, terminal[4] = {0};
  flow_attempt_bank_bounds(&lanes, &bounds, initial, terminal);
  for (unsigned base = 1; base <= lanes.count; base += 64u) {
    unsigned bank = (base - 1u) / 64u;
    unsigned start = initial[bank] - 1u, end = terminal[bank];
    bool sparse = end - start < graph->point_count / 2u;
    bool prune_edges = sparse && end != order->count;
    shell_flow_point_set_t initialized;
    if (prune_edges)
      memset(initialized.bits, 0, (graph->point_count + 7u) / 8u);
    if (sparse) {
      /* Only points within the observation interval can carry a useful
       * history. Outgoing edges beyond its end cannot return to it. */
      for (unsigned j = start; j < end; ++j) {
        uint16_t at = order->points[j];
        memset(histories + (size_t)at * limit, 0, limit * sizeof(*histories));
        if (prune_edges)
          shell_flow_point_insert(&initialized, at);
        ORIGIN_WORK(SHELLSPLIT_TEST_WORK_FLOW_ATTEMPT_SUFFIX_INIT);
      }
    } else {
      memset(histories, 0,
             (size_t)graph->point_count * limit * sizeof(*histories));
    }
    for (unsigned j = start; j < end; ++j) {
      ORIGIN_WORK(SHELLSPLIT_TEST_WORK_FLOW_ATTEMPT_ORDER_VISIT);
      uint16_t id = order->points[j];
      uint64_t *history = histories + (size_t)id * limit;
      uint16_t witness = flow_crossing_observation(
          &lanes, labels, weights, offsets, id, history, base, limit);
      if (witness != SHELL_FLOW_NO_POINT)
        return witness;
      if (!history[0])
        continue;
      shell_flow_adjacency_t next = flow_retained_outgoing(graph, id, resets);
      unsigned original_lane =
          next.count ? (unsigned)(next.points - graph->points[id].successor)
                     : 0u;
      for (uint16_t e = 0; e < next.count; ++e) {
        uint16_t target = next.points[e];
        if (prune_edges && !shell_flow_point_contains(&initialized, target))
          continue;
        uint64_t *to = histories + (size_t)target * limit;
        uint16_t cut = flow_key_cut_at(graph, key_cuts, id, original_lane + e);
        uint64_t blocked =
            shell_flow_label_bit(lanes.lane[(uint8_t)cut], base) |
            shell_flow_label_bit(lanes.lane[cut >> 8], base);
        if (!blocked)
          flow_repeat_join(to, history, limit);
        else
          for (unsigned k = 0; k < limit; ++k)
            to[k] |= history[k] & ~blocked;
      }
    }
  }
  return SHELL_FLOW_NO_POINT;
}

static inline SHELL_NONNULL(1, 2, 3, 5) uint16_t
    flow_occurrences_components(const shell_flow_graph_t *graph,
                                const shell_flow_components_t *index,
                                const uint8_t *labels, unsigned limit,
                                uint64_t *histories, const uint8_t *weights,
                                const uint16_t *offsets, bool any_key,
                                const shell_flow_edge_cuts_t *resets) {
  flow_repeat_lanes_t lanes = {.any_key = any_key};
  flow_observation_bounds_t bounds = {0};
  unsigned threshold =
      flow_key_threshold(graph, labels, offsets, weights, limit, any_key);
  for (uint16_t c = 0; c < index->count; ++c) {
    if (shell_flow_component_is_cyclic(index, c)) {
      for (uint16_t j = index->offsets[c]; j < index->offsets[c + 1u]; ++j) {
        uint16_t at = index->points[j];
        flow_observation_range_t span = flow_observation_range(offsets, at);
        for (uint16_t k = span.first; k < span.end; ++k)
          if (labels[k] && (!weights || weights[k]))
            return k;
      }
    } else {
      uint16_t at = index->points[index->offsets[c]];
      flow_register_observations(&lanes, &bounds, labels, weights, offsets, at,
                                 threshold, index->count - c);
    }
  }

  /* All remaining observations are in singleton, noncyclic components.
   * Any path entering a label-free component can reach each of its exits. */
  uint16_t initial[4] = {0}, terminal[4] = {0};
  flow_attempt_bank_bounds(&lanes, &bounds, initial, terminal);
  for (unsigned base = 1; base <= lanes.count; base += 64u) {
    unsigned bank = (base - 1u) / 64u;
    uint16_t live = index->count + 1u - initial[bank];
    uint16_t floor = index->count - terminal[bank];
    memset(histories + (size_t)floor * limit, 0,
           (size_t)(live - floor) * limit * sizeof(*histories));
    for (uint16_t i = live; i > floor; --i) {
      ORIGIN_WORK(SHELLSPLIT_TEST_WORK_FLOW_ATTEMPT_COMPONENT_VISIT);
      uint16_t c = i - 1u, first_point = index->offsets[c];
      uint16_t end = index->offsets[i], point = index->points[first_point];
      uint64_t *history = histories + (size_t)c * limit;
      uint16_t witness = flow_crossing_observation(
          &lanes, labels, weights, offsets, point, history, base, limit);
      if (witness != SHELL_FLOW_NO_POINT)
        return witness;
      if (!history[0])
        continue;
      for (uint16_t j = first_point; j < end; ++j) {
        shell_flow_adjacency_t next =
            flow_retained_outgoing(graph, index->points[j], resets);
        for (uint16_t e = 0; e < next.count; ++e) {
          uint16_t to = index->component[next.points[e]];
          if (to != c && to >= floor)
            flow_repeat_join(histories + (size_t)to * limit, history, limit);
        }
      }
    }
  }
  return SHELL_FLOW_NO_POINT;
}

uint16_t shell_flow_label_repeat_ordered(const shell_flow_graph_t *graph,
                                         const shell_flow_order_t *order,
                                         const uint8_t *labels) {
  uint64_t histories[SHELL_FLOW_MAX_POINTS];
  return flow_occurrences_ordered(graph, order, labels, 1, histories, NULL,
                                  NULL, false, NULL, (flow_key_cut_view_t){0});
}

uint16_t
shell_flow_label_repeat_components(const shell_flow_graph_t *graph,
                                   const shell_flow_components_t *index,
                                   const uint8_t *labels) {
  uint64_t histories[SHELL_FLOW_MAX_POINTS];
  return flow_occurrences_components(graph, index, labels, 1, histories, NULL,
                                     NULL, false, NULL);
}

uint16_t
shell_flow_label_third_occurrence_ordered(const shell_flow_graph_t *graph,
                                          const shell_flow_order_t *order,
                                          const uint8_t *labels) {
  uint64_t histories[2u * SHELL_FLOW_MAX_POINTS];
  return flow_occurrences_ordered(graph, order, labels, 2, histories, NULL,
                                  NULL, false, NULL, (flow_key_cut_view_t){0});
}

uint16_t shell_flow_label_third_occurrence_components(
    const shell_flow_graph_t *graph, const shell_flow_components_t *index,
    const uint8_t *labels) {
  uint64_t histories[2u * SHELL_FLOW_MAX_POINTS];
  return flow_occurrences_components(graph, index, labels, 2, histories, NULL,
                                     NULL, false, NULL);
}

static SHELL_NONNULL(1, 2, 3) uint16_t
    flow_occurrences_wider(const shell_flow_graph_t *graph,
                           const shell_flow_schedule_t *schedule,
                           const uint8_t *labels, uint8_t limit,
                           const uint8_t *weights, const uint16_t *offsets,
                           bool any_key, const shell_flow_edge_cuts_t *resets) {
  uint64_t histories[SHELL_FLOW_MAX_ATTEMPT_LIMIT * SHELL_FLOW_MAX_POINTS];
  if (schedule->acyclic)
    return flow_occurrences_ordered(graph, &schedule->order, labels, limit,
                                    histories, weights, offsets, any_key,
                                    resets, (flow_key_cut_view_t){0});
  return flow_occurrences_components(graph, &schedule->components, labels,
                                     limit, histories, weights, offsets,
                                     any_key, resets);
}

uint16_t shell_flow_label_attempt_limit(const shell_flow_graph_t *graph,
                                        const shell_flow_schedule_t *schedule,
                                        const uint8_t *labels, uint8_t limit) {
  switch (limit) {
  case 1:
    return schedule->acyclic ? shell_flow_label_repeat_ordered(
                                   graph, &schedule->order, labels)
                             : shell_flow_label_repeat_components(
                                   graph, &schedule->components, labels);
  case 2:
    return schedule->acyclic ? shell_flow_label_third_occurrence_ordered(
                                   graph, &schedule->order, labels)
                             : shell_flow_label_third_occurrence_components(
                                   graph, &schedule->components, labels);
  default:
    return flow_occurrences_wider(graph, schedule, labels, limit, NULL, NULL,
                                  false, NULL);
  }
}

uint16_t shell_flow_weighted_label_attempt_limit(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const uint8_t *labels, const uint8_t *weights, uint8_t limit) {
  return flow_occurrences_wider(graph, schedule, labels, limit, weights, NULL,
                                false, NULL);
}

uint16_t shell_flow_sparse_label_attempt_limit(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const uint16_t *offsets, const uint8_t *labels, uint8_t limit) {
  return flow_occurrences_wider(graph, schedule, labels, limit, NULL, offsets,
                                false, NULL);
}

uint16_t shell_flow_sparse_weighted_label_attempt_limit(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const uint16_t *offsets, const uint8_t *labels, const uint8_t *weights,
    uint8_t limit) {
  return shell_flow_sparse_weighted_label_attempt_limit_on_schedule(
      graph, schedule, NULL, offsets, labels, weights, limit);
}

uint16_t shell_flow_sparse_weighted_label_attempt_limit_on_schedule(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const shell_flow_edge_cuts_t *resets, const uint16_t *offsets,
    const uint8_t *labels, const uint8_t *weights, uint8_t limit) {
  return flow_occurrences_wider(graph, schedule, labels, limit, weights,
                                offsets, false, resets);
}

uint16_t shell_flow_sparse_weighted_key_attempt_limit_on_schedule(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const shell_flow_edge_cuts_t *resets, const uint16_t *offsets,
    const uint8_t *keys, const uint8_t *weights, uint8_t limit) {
  return flow_occurrences_wider(graph, schedule, keys, limit, weights, offsets,
                                true, resets);
}

uint16_t shell_flow_sparse_weighted_key_selective_limit_ordered(
    const shell_flow_graph_t *graph, const shell_flow_order_t *order,
    const shell_flow_edge_cuts_t *resets, const uint16_t (*key_cuts)[2],
    const uint16_t *offsets, const uint8_t *keys, const uint8_t *weights,
    uint8_t limit) {
  uint64_t histories[SHELL_FLOW_MAX_ATTEMPT_LIMIT * SHELL_FLOW_MAX_POINTS];
  return flow_occurrences_ordered(graph, order, keys, limit, histories, weights,
                                  offsets, true, resets,
                                  (flow_key_cut_view_t){.point = key_cuts});
}

uint16_t shell_flow_sparse_weighted_owner_key_selective_limit_ordered(
    const shell_flow_graph_t *graph, const shell_flow_order_t *order,
    const shell_flow_edge_cuts_t *resets,
    const shell_flow_edge_cuts_t *selected, const uint16_t *owner_keys,
    const uint16_t *offsets, const uint8_t *keys, const uint8_t *weights,
    uint8_t limit) {
  uint64_t histories[SHELL_FLOW_MAX_ATTEMPT_LIMIT * SHELL_FLOW_MAX_POINTS];
  return flow_occurrences_ordered(
      graph, order, keys, limit, histories, weights, offsets, true, resets,
      (flow_key_cut_view_t){.selected = selected, .owner = owner_keys});
}

uint16_t shell_flow_sparse_key_attempt_limit(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const uint16_t *offsets, const uint8_t *keys, uint8_t limit) {
  return flow_occurrences_wider(graph, schedule, keys, limit, NULL, offsets,
                                true, NULL);
}

uint16_t shell_flow_sparse_key_attempt_limit_with_reset_schedule(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const shell_flow_edge_cuts_t *resets, const uint16_t *offsets,
    const uint8_t *keys, uint8_t limit) {
  return flow_occurrences_wider(graph, schedule, keys, limit, NULL, offsets,
                                true, resets);
}

uint16_t shell_flow_sparse_key_selective_limit_ordered(
    const shell_flow_graph_t *graph, const shell_flow_order_t *order,
    const shell_flow_edge_cuts_t *resets, const uint16_t (*key_cuts)[2],
    const uint16_t *offsets, const uint8_t *keys, uint8_t limit) {
  uint64_t histories[SHELL_FLOW_MAX_ATTEMPT_LIMIT * SHELL_FLOW_MAX_POINTS];
  return flow_occurrences_ordered(graph, order, keys, limit, histories, NULL,
                                  offsets, true, resets,
                                  (flow_key_cut_view_t){.point = key_cuts});
}

uint16_t shell_flow_sparse_weighted_selective_limit_ordered(
    const shell_flow_graph_t *graph, const shell_flow_order_t *order,
    const shell_flow_edge_cuts_t *resets, const uint16_t (*key_cuts)[2],
    const uint16_t *offsets, const uint8_t *keys, const uint8_t *weights,
    uint8_t limit) {
  uint64_t histories[SHELL_FLOW_MAX_ATTEMPT_LIMIT * SHELL_FLOW_MAX_POINTS];
  return flow_occurrences_ordered(graph, order, keys, limit, histories, weights,
                                  offsets, false, resets,
                                  (flow_key_cut_view_t){.point = key_cuts});
}

enum { CUT_FAMILY = 1u, SEEN_FAMILY = 2u };

static SHELL_NONNULL(1, 4) void flow_partition_reset_families(
    const shell_flow_graph_t *graph, flow_key_cut_view_t key_cuts,
    const shell_flow_components_t *components, uint8_t *flags) {
  uint16_t points = graph->point_count;
  if (key_cuts.selected) {
    unsigned bytes = (points + 7u) / 8u, tail = points % 8u;
    for (unsigned lane = 0; lane < 2; ++lane)
      for (unsigned byte = 0; byte < bytes; ++byte)
        for (unsigned bits = flow_live_bits(&key_cuts.selected->edge[lane],
                                            byte, bytes, tail);
             bits; bits &= bits - 1u) {
          uint16_t at = (uint16_t)(8u * byte + shell_ctz32(bits));
          if (lane >= graph->points[at].successor_count ||
              (components && components->component[at] == SHELL_FLOW_NO_POINT))
            continue;
          uint16_t cut = flow_key_cut_at(graph, key_cuts, at, lane);
          flags[(uint8_t)cut] |= CUT_FAMILY;
          flags[cut >> 8] |= CUT_FAMILY;
        }
    return;
  }
  for (uint16_t at = 0; at < points; ++at) {
    if (components && components->component[at] == SHELL_FLOW_NO_POINT)
      continue;
    for (unsigned e = 0; e < graph->points[at].successor_count; ++e) {
      uint16_t cut = flow_key_cut_at(graph, key_cuts, at, e);
      flags[(uint8_t)cut] |= CUT_FAMILY;
      flags[cut >> 8] |= CUT_FAMILY;
    }
  }
}

static SHELL_NONNULL(1, 3, 4, 5, 6) void partition_selective_keys(
    const shell_flow_graph_t *graph, flow_key_cut_view_t key_cuts,
    const uint16_t *offsets, const uint8_t *keys, uint8_t *packed,
    shell_flow_key_partition_t *result,
    const shell_flow_components_t *components, const uint8_t *weights,
    uint8_t limit) {
  uint8_t flags[UINT8_MAX + 1u] = {0}, upper[UINT8_MAX + 1u] = {0};
  uint16_t points = graph->point_count;
  result->selective_count = 0;
  result->any_packed = result->wildcard = false;
  flow_partition_reset_families(graph, key_cuts, components, flags);
  for (uint16_t at = 0; at < points; ++at) {
    uint16_t component = components ? components->component[at] : 0u;
    bool repeats = components && component != SHELL_FLOW_NO_POINT &&
                   shell_flow_component_is_cyclic(components, component);
    for (uint16_t i = offsets[at]; i < offsets[at + 1u]; ++i) {
      uint8_t key = keys[i];
      unsigned weight = weights ? weights[i] : 1u;
      if (!key || !weight || component == SHELL_FLOW_NO_POINT) {
        packed[i] = 0u;
        continue;
      }
      flags[key] |= SEEN_FAMILY;
      packed[i] = flags[key] & CUT_FAMILY ? 0u : key;
      if (!components)
        result->any_packed |= packed[i] != 0u;
      if (components) {
        unsigned sum = upper[key] + weight;
        upper[key] =
            repeats || sum > limit ? (uint8_t)(limit + 1u) : (uint8_t)sum;
      }
    }
  }
  result->wildcard = (flags[SHELL_FLOW_ANY_ATTEMPT_KEY] & SEEN_FAMILY) != 0;
  unsigned unknown = upper[SHELL_FLOW_ANY_ATTEMPT_KEY];
  if (components)
    result->any_packed = unknown > limit;
  for (unsigned key = 1u; key < SHELL_FLOW_ANY_ATTEMPT_KEY; ++key) {
    if (components && upper[key] + unknown <= limit)
      continue;
    if (flags[key] & CUT_FAMILY) {
      if (result->wildcard || (flags[key] & SEEN_FAMILY))
        result->selective[result->selective_count++] = (uint8_t)key;
    } else if (components && (flags[key] & SEEN_FAMILY)) {
      result->any_packed = true;
    }
  }
}

void shell_flow_partition_selective_keys(const shell_flow_graph_t *graph,
                                         const uint16_t (*key_cuts)[2],
                                         const uint16_t *offsets,
                                         const uint8_t *keys, uint8_t *packed,
                                         shell_flow_key_partition_t *result) {
  partition_selective_keys(graph, (flow_key_cut_view_t){.point = key_cuts},
                           offsets, keys, packed, result, NULL, NULL, 0u);
}

void shell_flow_partition_selective_keys_for_limit(
    const shell_flow_graph_t *graph, const shell_flow_components_t *components,
    const uint16_t (*key_cuts)[2], const uint16_t *offsets, const uint8_t *keys,
    const uint8_t *weights, uint8_t limit, uint8_t *packed,
    shell_flow_key_partition_t *result) {
  partition_selective_keys(graph, (flow_key_cut_view_t){.point = key_cuts},
                           offsets, keys, packed, result, components, weights,
                           limit);
}

void shell_flow_partition_owner_selective_keys_for_limit(
    const shell_flow_graph_t *graph, const shell_flow_components_t *components,
    const shell_flow_edge_cuts_t *selected, const uint16_t *owner_keys,
    const uint16_t *offsets, const uint8_t *keys, const uint8_t *weights,
    uint8_t limit, uint8_t *packed, shell_flow_key_partition_t *result) {
  partition_selective_keys(
      graph, (flow_key_cut_view_t){.selected = selected, .owner = owner_keys},
      offsets, keys, packed, result, components, weights, limit);
}

/* A single-cap caller stops at its first crossing. A frontier caller
 * records only new maxima in the same visit order, so each cap is filled
 * once and its witness is identical to the single-cap query. */
static inline SHELL_NONNULL(1) bool flow_total_crossings(
    unsigned *next_cap, unsigned limit, unsigned incoming, unsigned count,
    uint16_t first, bool unbounded, uint16_t *frontier, uint16_t *witness) {
  if (!frontier) {
    if (!unbounded && count <= limit)
      return false;
    *witness = unbounded ? first : (uint16_t)(first + limit - incoming);
    return true;
  }
  while (*next_cap <= limit && (unbounded || *next_cap < count)) {
    frontier[*next_cap] =
        unbounded ? first : (uint16_t)(first + *next_cap - incoming);
    ++*next_cap;
  }
  return *next_cap > limit;
}

static SHELL_NONNULL(1, 2, 3) uint16_t
    sparse_total_attempt_limit(const shell_flow_graph_t *graph,
                               const shell_flow_schedule_t *schedule,
                               const uint16_t *offsets, uint8_t limit,
                               const shell_flow_point_set_t *completion_live,
                               const shell_flow_edge_cuts_t *resets,
                               uint16_t *frontier) {
  unsigned next_cap = 0;
  uint16_t witness = SHELL_FLOW_NO_POINT;
  if (!frontier && offsets[graph->point_count] <= limit && schedule->acyclic)
    return SHELL_FLOW_NO_POINT;
  uint8_t longest[SHELL_FLOW_MAX_POINTS];
  if (schedule->acyclic) {
    const shell_flow_order_t *order = &schedule->order;
    memset(longest, 0, graph->point_count);
    for (uint16_t j = 0; j < order->count; ++j) {
      uint16_t point = order->points[j];
      if (completion_live && !shell_flow_point_contains(completion_live, point))
        continue;
      unsigned count = longest[point] + offsets[point + 1u] - offsets[point];
      if (flow_total_crossings(&next_cap, limit, longest[point], count,
                               offsets[point], false, frontier, &witness))
        return witness;
      shell_flow_adjacency_t next =
          flow_retained_outgoing(graph, point, resets);
      for (uint16_t e = 0; e < next.count; ++e)
        if (longest[next.points[e]] < count)
          longest[next.points[e]] = (uint8_t)count;
    }
  } else {
    const shell_flow_components_t *index = &schedule->components;
    memset(longest, 0, index->count);
    for (uint16_t i = index->count; i; --i) {
      uint16_t c = i - 1u;
      /* A backward-closed set contains either all or none of an SCC. */
      if (completion_live &&
          !shell_flow_point_contains(completion_live,
                                     index->points[index->offsets[c]]))
        continue;
      unsigned count = longest[c];
      bool cyclic = shell_flow_component_is_cyclic(index, c);
      for (uint16_t j = index->offsets[c]; j < index->offsets[i]; ++j) {
        uint16_t point = index->points[j];
        unsigned weight = offsets[point + 1u] - offsets[point];
        if (flow_total_crossings(&next_cap, limit, count, count + weight,
                                 offsets[point], weight && cyclic, frontier,
                                 &witness))
          return witness;
        count += weight;
        /* Cyclic components that reach this step have zero weight, so
         * every exit receives their same maximum incoming count. */
        shell_flow_adjacency_t next =
            flow_retained_outgoing(graph, point, resets);
        for (uint16_t e = 0; e < next.count; ++e) {
          uint16_t to = index->component[next.points[e]];
          if (to != c && longest[to] < count)
            longest[to] = (uint8_t)count;
        }
      }
    }
  }
  return SHELL_FLOW_NO_POINT;
}

uint16_t
shell_flow_sparse_total_attempt_limit(const shell_flow_graph_t *graph,
                                      const shell_flow_schedule_t *schedule,
                                      const uint16_t *offsets, uint8_t limit) {
  return sparse_total_attempt_limit(graph, schedule, offsets, limit, NULL, NULL,
                                    NULL);
}

uint16_t shell_flow_sparse_total_attempt_limit_to_completion(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const uint16_t *offsets, uint8_t limit,
    const shell_flow_point_set_t *completion_live) {
  return sparse_total_attempt_limit(graph, schedule, offsets, limit,
                                    completion_live, NULL, NULL);
}

void shell_flow_schedule_build_between_resets(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *reached,
    const shell_flow_edge_cuts_t *resets, shell_flow_schedule_t *out) {
  /* Every originally reached point can start a retained interval at
   * zero. Its actual prefix count is nonnegative, so extending back to
   * entry or the last reset can only increase the interval's count. */
  flow_schedule_build_retained(graph, reached, out, resets);
}

uint16_t shell_flow_sparse_total_attempt_limit_with_reset_schedule(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const shell_flow_edge_cuts_t *resets, const uint16_t *offsets,
    uint8_t limit) {
  return sparse_total_attempt_limit(graph, schedule, offsets, limit, NULL,
                                    resets, NULL);
}

uint16_t shell_flow_sparse_total_attempt_limit_between_resets(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *reached,
    const shell_flow_edge_cuts_t *resets, const uint16_t *offsets,
    uint8_t limit) {
  shell_flow_schedule_t schedule;
  shell_flow_schedule_build_between_resets(graph, reached, resets, &schedule);
  return shell_flow_sparse_total_attempt_limit_with_reset_schedule(
      graph, &schedule, resets, offsets, limit);
}

uint16_t shell_flow_sparse_total_attempt_limit_on_schedule(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const shell_flow_edge_cuts_t *resets, const uint16_t *offsets,
    uint8_t limit, const shell_flow_point_set_t *completion_live) {
  return sparse_total_attempt_limit(graph, schedule, offsets, limit,
                                    completion_live, resets, NULL);
}

static bool flow_key_family_contains(uint8_t observation, uint8_t key,
                                     bool include_unresolved) {
  return observation == key ||
         (include_unresolved && observation == SHELL_FLOW_ANY_ATTEMPT_KEY);
}

_Static_assert(SHELL_FLOW_MAX_POINTS *(SHELL_FLOW_MAX_ATTEMPT_LIMIT + 1u) <
                   SHELL_FLOW_NO_POINT,
               "the saturated weighted projection fits the sparse offsets");

typedef struct {
  shell_flow_schedule_t schedule;
  shell_flow_edge_cuts_t cuts;
  uint32_t selective_sum;
  uint16_t selective_count;
} flow_family_schedule_t;

typedef struct {
  flow_family_schedule_t *entries;
  unsigned capacity, count, last;
} flow_family_schedules_t;

typedef struct {
  shell_flow_point_set_t reached;
  shell_flow_edge_cuts_t cuts;
  uint16_t owners[SHELL_FLOW_MAX_POINTS], count;
} flow_family_projection_t;

_Static_assert(4u * SHELL_FLOW_MAX_POINTS < UINT16_MAX,
               "selective reset incidences fit one-based link indices");

/* At most two keys on each of two outgoing edges. The lists only index
 * existing reset facts; no per-family point bitmap or topology is stored. */
typedef struct {
  uint16_t head[UINT8_MAX + 1u], count;
  struct {
    uint16_t edge, next;
  } entries[4u * SHELL_FLOW_MAX_POINTS];
} flow_family_reset_index_t;

static inline SHELL_NONNULL(1) void flow_family_reset_add(
    flow_family_reset_index_t *index, uint8_t key, uint16_t edge) {
  if (!key || key == SHELL_FLOW_ANY_ATTEMPT_KEY)
    return;
  unsigned entry = index->count++;
  index->entries[entry].edge = edge;
  index->entries[entry].next = index->head[key];
  index->head[key] = (uint16_t)(entry + 1u);
}

static inline SHELL_NONNULL(1, 2) void flow_family_reset_index_edge(
    const shell_flow_edge_cuts_t *base, flow_family_reset_index_t *index,
    uint16_t at, unsigned lane, uint16_t keys) {
  if (!keys || shell_flow_point_contains(&base->edge[lane], at))
    return;
  uint8_t first = (uint8_t)keys, second = (uint8_t)(keys >> 8);
  uint16_t edge = (uint16_t)(2u * at + lane);
  flow_family_reset_add(index, first, edge);
  if (second != first)
    flow_family_reset_add(index, second, edge);
}

/* Build the induced reached/selected-exit subgraph once per batch.
 * Its outgoing boundary edges cannot lead back to a live point. Cut them
 * explicitly so the ordinary retained scheduler still sees a closure.
 * This is not a reset imposed on the script; no observation outside the
 * selected exit scope can contribute to this interval. */
static SHELL_NONNULL(1, 2, 6, 7) void flow_family_projection_prepare(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *reached,
    const shell_flow_point_set_t *live, const shell_flow_edge_cuts_t *resets,
    flow_key_cut_view_t reset_keys, const uint16_t *offsets,
    flow_family_projection_t *out, flow_family_reset_index_t *index) {
  out->cuts = resets ? *resets : (shell_flow_edge_cuts_t){0};
  out->reached = *reached;
  out->count = 0;
  const unsigned bytes = (graph->point_count + 7u) / 8u;
  const unsigned tail = graph->point_count % 8u;
  if (live)
    for (unsigned byte = 0; byte < bytes; ++byte)
      out->reached.bits[byte] &= live->bits[byte];
  for (unsigned byte = 0; byte < bytes; ++byte)
    for (unsigned bits = flow_live_bits(&out->reached, byte, bytes, tail); bits;
         bits &= bits - 1u) {
      uint16_t at = (uint16_t)(byte * 8u + shell_ctz32(bits));
      ORIGIN_WORK(SHELLSPLIT_TEST_WORK_FLOW_FAMILY_LIVE_OWNER);
      const shell_flow_point_t *point = &graph->points[at];
      if (live) {
        if (point->successor_count &&
            !shell_flow_point_contains(&out->reached, point->successor[0]))
          shell_flow_point_insert(&out->cuts.edge[0], at);
        if (point->successor_count > 1u &&
            !shell_flow_point_contains(&out->reached, point->successor[1]))
          shell_flow_point_insert(&out->cuts.edge[1], at);
      }
      if (index && !reset_keys.selected) {
        if (point->successor_count)
          flow_family_reset_index_edge(
              &out->cuts, index, at, 0,
              flow_key_cut_at(graph, reset_keys, at, 0u));
        if (point->successor_count > 1u)
          flow_family_reset_index_edge(
              &out->cuts, index, at, 1,
              flow_key_cut_at(graph, reset_keys, at, 1u));
      }
      if (offsets[at] != offsets[at + 1u] ||
          (!index && ((point->successor_count &&
                       flow_key_cut_at(graph, reset_keys, at, 0u)) ||
                      (point->successor_count > 1u &&
                       flow_key_cut_at(graph, reset_keys, at, 1u)))))
        out->owners[out->count++] = at;
    }
  if (index && reset_keys.selected)
    for (unsigned lane = 0; lane < 2u; ++lane)
      for (unsigned byte = 0; byte < bytes; ++byte) {
        unsigned selected = reset_keys.selected->edge[lane].bits[byte] &
                            flow_live_bits(&out->reached, byte, bytes, tail);
        for (; selected; selected &= selected - 1u) {
          uint16_t at = (uint16_t)(8u * byte + shell_ctz32(selected));
          if (lane < graph->points[at].successor_count)
            flow_family_reset_index_edge(
                &out->cuts, index, at, lane,
                flow_key_cut_at(graph, reset_keys, at, lane));
        }
      }
}

/* Observation indices and NO_POINT occupy the full 16-bit return domain. */
enum { FLOW_FAMILY_BUDGET_EXHAUSTED = UINT16_MAX + 1u };

/* A metered family batch either proves its result or returns exhaustion;
 * the partial materialization is never visible to callers. Unmetered
 * queries use the same search and retain the same first-hit order. */
static inline bool flow_family_spend(uint32_t *remaining, uint32_t cost) {
  if (!remaining)
    return true;
  if (cost > *remaining)
    return false;
  *remaining -= cost;
  return true;
}

/* Index only live owner/key incidences. Unresolved observations get one
 * shared list rather than one replicated entry per family. The caller
 * selects this path only when the observation arena fits this bound. */
typedef struct {
  uint16_t head[UINT8_MAX + 1u];
  struct {
    uint16_t owner, next, amount;
  } entries[SHELL_FLOW_MAX_POINTS];
} flow_family_observation_index_t;

static SHELL_NONNULL(1, 2, 3, 4) bool flow_family_index_observations(
    const flow_family_projection_t *projection, const uint16_t *offsets,
    const uint8_t *keys, flow_family_observation_index_t *index,
    const uint8_t *weights, uint8_t limit, bool include_unresolved,
    uint32_t *remaining) {
  memset(index->head, 0, sizeof index->head);
  uint16_t used = 0u;
  const unsigned cap = weights ? (unsigned)limit + 1u : UINT16_MAX;
  /* Prepending in reverse owner order gives two sorted streams which can
   * be merged without changing the observation's original ordinal. */
  for (uint16_t pos = projection->count; pos; --pos) {
    uint16_t owner = projection->owners[pos - 1u];
    for (uint16_t i = offsets[owner]; i < offsets[owner + 1u]; ++i) {
      if (!flow_family_spend(remaining, 1u))
        return false;
      ORIGIN_WORK(SHELLSPLIT_TEST_WORK_FLOW_FAMILY_OBSERVATION_SCAN);
      uint8_t key = keys[i];
      unsigned weight = weights ? weights[i] : 1u;
      if (!key || !weight ||
          (key == SHELL_FLOW_ANY_ATTEMPT_KEY && !include_unresolved))
        continue;
      uint16_t previous = index->head[key];
      if (previous && index->entries[previous - 1u].owner == owner) {
        uint16_t *amount = &index->entries[previous - 1u].amount;
        unsigned total = *amount + weight;
        *amount = (uint16_t)(total < cap ? total : cap);
        continue;
      }
      index->entries[used].owner = owner;
      index->entries[used].next = previous;
      index->entries[used].amount = (uint16_t)(weight < cap ? weight : cap);
      index->head[key] = ++used;
    }
  }
  return true;
}

static SHELL_NONNULL(1, 2, 3, 4) uint16_t flow_family_next_observation_owner(
    const flow_family_observation_index_t *index, uint16_t *named,
    uint16_t *wildcard, unsigned *amount) {
  uint16_t a = *named ? index->entries[*named - 1u].owner : SHELL_FLOW_NO_POINT;
  uint16_t b =
      *wildcard ? index->entries[*wildcard - 1u].owner : SHELL_FLOW_NO_POINT;
  if (a == SHELL_FLOW_NO_POINT && b == SHELL_FLOW_NO_POINT)
    return SHELL_FLOW_NO_POINT;
  if (a <= b) {
    *amount += index->entries[*named - 1u].amount;
    *named = index->entries[*named - 1u].next;
  }
  if (b <= a) {
    *amount += index->entries[*wildcard - 1u].amount;
    *wildcard = index->entries[*wildcard - 1u].next;
  }
  return a < b ? a : b;
}

static SHELL_NONNULL(1, 2, 4, 5, 10) uint32_t sparse_key_family_interval_limit(
    const shell_flow_graph_t *graph, const flow_family_projection_t *projection,
    flow_key_cut_view_t reset_keys, const uint16_t *offsets,
    const uint8_t *keys, const uint8_t *weights, uint8_t key, uint8_t limit,
    bool include_unresolved, flow_family_schedules_t *memo,
    const flow_family_reset_index_t *index,
    const flow_family_observation_index_t *observations, uint32_t *remaining) {
  if (!key || key == SHELL_FLOW_ANY_ATTEMPT_KEY)
    return SHELL_FLOW_NO_POINT;
  shell_flow_edge_cuts_t cut = projection->cuts;
  uint32_t selective_sum = 0u;
  uint16_t selective_count = 0u;
  if (index)
    for (uint16_t link = index->head[key]; link;
         link = index->entries[link - 1u].next) {
      if (!flow_family_spend(remaining, 1u))
        return FLOW_FAMILY_BUDGET_EXHAUSTED;
      uint16_t edge = index->entries[link - 1u].edge;
      ++selective_count;
      selective_sum += edge;
      ORIGIN_WORK(SHELLSPLIT_TEST_WORK_FLOW_FAMILY_RESET_INCIDENCE);
      shell_flow_point_insert(&cut.edge[edge % 2u], edge / 2u);
    }
  uint16_t projected[SHELL_FLOW_MAX_POINTS + 1u];
  uint16_t count = 0, cursor = 0, only = SHELL_FLOW_NO_POINT;
  uint16_t named = observations ? observations->head[key] : 0u;
  uint16_t wildcard = observations && include_unresolved
                          ? observations->head[SHELL_FLOW_ANY_ATTEMPT_KEY]
                          : 0u;
  for (uint16_t i = 0;; ++i) {
    unsigned amount = 0u;
    uint16_t at = observations ? flow_family_next_observation_owner(
                                     observations, &named, &wildcard, &amount)
                  : i < projection->count ? projection->owners[i]
                                          : SHELL_FLOW_NO_POINT;
    if (at == SHELL_FLOW_NO_POINT)
      break;
    if (!flow_family_spend(remaining, 1u))
      return FLOW_FAMILY_BUDGET_EXHAUSTED;
    ORIGIN_WORK(SHELLSPLIT_TEST_WORK_FLOW_FAMILY_PROJECT_OWNER);
    if (!index) {
      const shell_flow_point_t *point = &graph->points[at];
      /* The two cut planes are independent. Never walk past the fixed
       * successor domain based on the stored successor count. */
      if (point->successor_count) {
        uint16_t selective = flow_key_cut_at(graph, reset_keys, at, 0u);
        if ((uint8_t)selective == key || (selective >> 8) == key)
          shell_flow_point_insert(&cut.edge[0], at);
      }
      if (point->successor_count > 1u) {
        uint16_t selective = flow_key_cut_at(graph, reset_keys, at, 1u);
        if ((uint8_t)selective == key || (selective >> 8) == key)
          shell_flow_point_insert(&cut.edge[1], at);
      }
    }
    if (observations) {
      if (weights && amount > limit)
        amount = (unsigned)limit + 1u;
    } else {
      for (uint16_t j = offsets[at]; j < offsets[at + 1u]; ++j) {
        if (!flow_family_spend(remaining, 1u))
          return FLOW_FAMILY_BUDGET_EXHAUSTED;
        ORIGIN_WORK(SHELLSPLIT_TEST_WORK_FLOW_FAMILY_OBSERVATION_SCAN);
        if (!flow_key_family_contains(keys[j], key, include_unresolved))
          continue;
        amount += weights ? weights[j] : 1u;
        if (weights && amount > limit) {
          amount = (unsigned)limit + 1u;
          break;
        }
      }
    }
    if (!amount)
      continue;
    if (!count) {
      only = at;
    } else {
      /* A single owner never needs offset storage. Materialize the
       * leading zeros only when the second observation owner arrives. */
      if (!flow_family_spend(remaining, at + 1u - cursor))
        return FLOW_FAMILY_BUDGET_EXHAUSTED;
      if (only < graph->point_count) {
        while (cursor <= only)
          projected[cursor++] = 0u;
        only = graph->point_count;
      }
      while (cursor <= at)
        projected[cursor++] = count;
    }
    count += (uint16_t)amount;
  }
  if (!count)
    return SHELL_FLOW_NO_POINT;
  size_t bytes = (graph->point_count + 7u) / 8u;
  flow_family_schedule_t *slot = NULL;
  for (unsigned i = 0; i < memo->count; ++i) {
    unsigned candidate_index = memo->last ^ i;
    flow_family_schedule_t *candidate = &memo->entries[candidate_index];
    bool exact_check = !index || selective_count != 0u;
    if (index) {
      if (!flow_family_spend(remaining, 1u))
        return FLOW_FAMILY_BUDGET_EXHAUSTED;
      if (candidate->selective_count != selective_count ||
          candidate->selective_sum != selective_sum)
        continue;
    }
    /* Every candidate in this batch shares the base cuts. An empty
     * selective set is exact; matching summaries of nonempty sets are
     * only a prefilter and must still compare the retained edge bits. */
    if (exact_check) {
      if (!flow_family_spend(remaining, 2u * (uint32_t)bytes))
        return FLOW_FAMILY_BUDGET_EXHAUSTED;
      ORIGIN_WORK(SHELLSPLIT_TEST_WORK_FLOW_FAMILY_TOPOLOGY_COMPARE);
      if (memcmp(cut.edge[0].bits, candidate->cuts.edge[0].bits, bytes) ||
          memcmp(cut.edge[1].bits, candidate->cuts.edge[1].bits, bytes))
        continue;
    }
    slot = candidate;
    memo->last = candidate_index;
    break;
  }
  uint16_t witness;
  if (only < graph->point_count) {
    /* A sole observation owner can exceed its interval budget on the
     * first visit, or by returning along a nonempty retained walk. On a
     * cyclic walk the first observation is the established SCC witness.
     * Do not evict a reusable multi-owner schedule for this query. */
    bool repeats;
    if (slot) {
      repeats = !slot->schedule.acyclic &&
                shell_flow_component_is_cyclic(
                    &slot->schedule.components,
                    slot->schedule.components.component[only]);
    } else {
      uint16_t revisit =
          flow_reaches_after_edge(graph, only, only, &cut, remaining);
      if (revisit == FLOW_SEARCH_BUDGET_EXHAUSTED)
        return FLOW_FAMILY_BUDGET_EXHAUSTED;
      repeats = revisit != SHELL_FLOW_NO_POINT;
    }
    if (!repeats && count <= limit)
      return SHELL_FLOW_NO_POINT;
    witness = repeats ? 0u : limit;
  } else {
    if (!flow_family_spend(remaining, graph->point_count + 1u - cursor))
      return FLOW_FAMILY_BUDGET_EXHAUSTED;
    while (cursor <= graph->point_count)
      projected[cursor++] = count;
    if (!slot) {
      if (!flow_family_spend(remaining, 7u * graph->point_count))
        return FLOW_FAMILY_BUDGET_EXHAUSTED;
      /* Prefer an empty slot, then the least recently used topology.
       * Keep counts local to the family and bound scratch by the graph. */
      unsigned index = memo->count < memo->capacity ? memo->count++
                       : memo->capacity == 1u       ? 0u
                                                    : memo->last ^ 1u;
      slot = &memo->entries[index];
      shell_flow_schedule_build_between_resets(graph, &projection->reached,
                                               &cut, &slot->schedule);
      slot->cuts = cut;
      slot->selective_count = selective_count;
      slot->selective_sum = selective_sum;
      memo->last = index;
      ORIGIN_WORK(SHELLSPLIT_TEST_WORK_FLOW_FAMILY_SCHEDULE);
    }
    if (!flow_family_spend(remaining, 2u * graph->point_count))
      return FLOW_FAMILY_BUDGET_EXHAUSTED;
    witness = sparse_total_attempt_limit(graph, &slot->schedule, projected,
                                         limit, NULL, &cut, NULL);
  }

  if (witness != SHELL_FLOW_NO_POINT) {
    /* Map the compact rank back without a second per-observation array.
     * Equal offsets identify empty points, never an observation owner. */
    uint16_t lo = 0u, hi = graph->point_count;
    if (only < hi) {
      lo = only;
      hi = (uint16_t)(only + 1u);
    }
    while (lo + 1u < hi) {
      if (!flow_family_spend(remaining, 1u))
        return FLOW_FAMILY_BUDGET_EXHAUSTED;
      uint16_t mid = (uint16_t)(lo + (hi - lo) / 2u);
      if (projected[mid] <= witness)
        lo = mid;
      else
        hi = mid;
    }
    uint16_t rank =
        only < graph->point_count ? witness : witness - projected[lo];
    for (uint16_t j = offsets[lo]; j < offsets[lo + 1u]; ++j) {
      if (!flow_family_spend(remaining, 1u))
        return FLOW_FAMILY_BUDGET_EXHAUSTED;
      if (flow_key_family_contains(keys[j], key, include_unresolved)) {
        unsigned weight = weights ? weights[j] : 1u;
        if (rank < weight)
          return j;
        rank -= (uint16_t)weight;
      }
    }
  }
  return SHELL_FLOW_NO_POINT;
}

uint16_t shell_flow_sparse_key_family_interval_limit(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *reached,
    const shell_flow_edge_cuts_t *resets, const uint16_t (*reset_keys)[2],
    const uint16_t *offsets, const uint8_t *keys, uint8_t key, uint8_t limit,
    bool include_unresolved, const shell_flow_point_set_t *completion_live) {
  flow_family_schedule_t entry;
  flow_family_schedules_t memo = {.entries = &entry, .capacity = 1u};
  flow_family_projection_t projection;
  flow_family_projection_prepare(graph, reached, completion_live, resets,
                                 (flow_key_cut_view_t){.point = reset_keys},
                                 offsets, &projection, NULL);
  return sparse_key_family_interval_limit(
      graph, &projection, (flow_key_cut_view_t){.point = reset_keys}, offsets,
      keys, NULL, key, limit, include_unresolved, &memo, NULL, NULL, NULL);
}

uint16_t shell_flow_sparse_weighted_family_interval_limit(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *reached,
    const shell_flow_edge_cuts_t *resets, const uint16_t (*reset_keys)[2],
    const uint16_t *offsets, const uint8_t *keys, const uint8_t *weights,
    uint8_t key, uint8_t limit, bool include_unresolved,
    const shell_flow_point_set_t *completion_live) {
  if (!limit || limit > SHELL_FLOW_MAX_ATTEMPT_LIMIT)
    return SHELL_FLOW_NO_POINT;
  flow_family_schedule_t entry;
  flow_family_schedules_t memo = {.entries = &entry, .capacity = 1u};
  flow_family_projection_t projection;
  flow_family_projection_prepare(graph, reached, completion_live, resets,
                                 (flow_key_cut_view_t){.point = reset_keys},
                                 offsets, &projection, NULL);
  return sparse_key_family_interval_limit(
      graph, &projection, (flow_key_cut_view_t){.point = reset_keys}, offsets,
      keys, weights, key, limit, include_unresolved, &memo, NULL, NULL, NULL);
}

static SHELL_NONNULL(1, 2, 5, 6, 8, 13) uint32_t
    sparse_family_interval_limit_batch(
        const shell_flow_graph_t *graph, const shell_flow_point_set_t *reached,
        const shell_flow_edge_cuts_t *resets, flow_key_cut_view_t reset_keys,
        const uint16_t *offsets, const uint8_t *keys, const uint8_t *weights,
        const uint8_t *families, unsigned family_count, uint8_t limit,
        bool include_unresolved, const shell_flow_point_set_t *completion_live,
        unsigned *tested, uint32_t *remaining) {
  *tested = 0u;
  if (!family_count ||
      (weights && (!limit || limit > SHELL_FLOW_MAX_ATTEMPT_LIMIT)))
    return SHELL_FLOW_NO_POINT;
  if (!flow_family_spend(remaining, graph->point_count))
    return FLOW_FAMILY_BUDGET_EXHAUSTED;
  flow_family_schedule_t entries[2];
  flow_family_schedules_t memo = {.entries = entries, .capacity = 2u};
  flow_family_projection_t projection;
  flow_family_reset_index_t backing;
  flow_family_reset_index_t *index = family_count > 1u ? &backing : NULL;
  if (index) {
    memset(index->head, 0, sizeof index->head);
    index->count = 0;
  }
  flow_family_projection_prepare(graph, reached, completion_live, resets,
                                 reset_keys, offsets, &projection, index);
  flow_family_observation_index_t observation_backing;
  flow_family_observation_index_t *observations =
      family_count >= 4u && projection.count >= 8u &&
              offsets[graph->point_count] <= SHELL_FLOW_MAX_POINTS
          ? &observation_backing
          : NULL;
  if (observations && !flow_family_index_observations(
                          &projection, offsets, keys, observations, weights,
                          limit, include_unresolved, remaining))
    return FLOW_FAMILY_BUDGET_EXHAUSTED;
  while (*tested < family_count) {
    if (!flow_family_spend(remaining, 1u))
      return FLOW_FAMILY_BUDGET_EXHAUSTED;
    uint8_t key = families[*tested];
    uint32_t witness = sparse_key_family_interval_limit(
        graph, &projection, reset_keys, offsets, keys, weights, key, limit,
        include_unresolved, &memo, index, observations, remaining);
    if (witness == FLOW_FAMILY_BUDGET_EXHAUSTED)
      return witness;
    ++*tested;
    if (witness != SHELL_FLOW_NO_POINT)
      return witness;
  }
  return SHELL_FLOW_NO_POINT;
}

uint16_t shell_flow_sparse_family_interval_limit_batch(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *reached,
    const shell_flow_edge_cuts_t *resets, const uint16_t (*reset_keys)[2],
    const uint16_t *offsets, const uint8_t *keys, const uint8_t *weights,
    const uint8_t *families, unsigned family_count, uint8_t limit,
    bool include_unresolved, const shell_flow_point_set_t *completion_live,
    unsigned *tested) {
  return sparse_family_interval_limit_batch(
      graph, reached, resets, (flow_key_cut_view_t){.point = reset_keys},
      offsets, keys, weights, families, family_count, limit, include_unresolved,
      completion_live, tested, NULL);
}

static SHELL_NONNULL(1, 2, 5, 6, 8, 13, 14) bool family_interval_limit_metered(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *reached,
    const shell_flow_edge_cuts_t *resets, flow_key_cut_view_t reset_keys,
    const uint16_t *offsets, const uint8_t *keys, const uint8_t *weights,
    const uint8_t *families, unsigned family_count, uint8_t limit,
    bool include_unresolved, const shell_flow_point_set_t *completion_live,
    uint32_t *remaining, uint16_t *witness) {
  unsigned tested;
  uint32_t result = sparse_family_interval_limit_batch(
      graph, reached, resets, reset_keys, offsets, keys, weights, families,
      family_count, limit, include_unresolved, completion_live, &tested,
      remaining);
  if (result == FLOW_FAMILY_BUDGET_EXHAUSTED) {
    *witness = SHELL_FLOW_NO_POINT;
    return false;
  }
  *witness = (uint16_t)result;
  return true;
}

bool shell_flow_sparse_family_interval_limit_metered(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *reached,
    const shell_flow_edge_cuts_t *resets, const uint16_t (*reset_keys)[2],
    const uint16_t *offsets, const uint8_t *keys, const uint8_t *weights,
    const uint8_t *families, unsigned family_count, uint8_t limit,
    bool include_unresolved, const shell_flow_point_set_t *completion_live,
    uint32_t *remaining, uint16_t *witness) {
  return family_interval_limit_metered(
      graph, reached, resets, (flow_key_cut_view_t){.point = reset_keys},
      offsets, keys, weights, families, family_count, limit, include_unresolved,
      completion_live, remaining, witness);
}

bool shell_flow_sparse_owner_family_interval_limit_metered(
    const shell_flow_graph_t *graph, const shell_flow_point_set_t *reached,
    const shell_flow_edge_cuts_t *resets,
    const shell_flow_edge_cuts_t *selected, const uint16_t *owner_keys,
    const uint16_t *offsets, const uint8_t *keys, const uint8_t *weights,
    const uint8_t *families, unsigned family_count, uint8_t limit,
    bool include_unresolved, const shell_flow_point_set_t *completion_live,
    uint32_t *remaining, uint16_t *witness) {
  return family_interval_limit_metered(
      graph, reached, resets,
      (flow_key_cut_view_t){.selected = selected, .owner = owner_keys}, offsets,
      keys, weights, families, family_count, limit, include_unresolved,
      completion_live, remaining, witness);
}

void shell_flow_sparse_total_attempt_frontier(
    const shell_flow_graph_t *graph, const shell_flow_schedule_t *schedule,
    const shell_flow_edge_cuts_t *resets, const uint16_t *offsets,
    const shell_flow_point_set_t *completion_live,
    uint16_t out[UINT8_MAX + 1u]) {
  for (unsigned cap = 0; cap <= UINT8_MAX; ++cap)
    out[cap] = SHELL_FLOW_NO_POINT;
  sparse_total_attempt_limit(graph, schedule, offsets, UINT8_MAX,
                             completion_live, resets, out);
}

uint16_t shell_flow_label_repeat(const shell_flow_graph_t *graph,
                                 const shell_flow_point_set_t *reached,
                                 const shell_flow_order_t *order,
                                 const uint8_t *labels) {
  if (order->acyclic)
    return shell_flow_label_repeat_ordered(graph, order, labels);
  shell_flow_components_t components;
  shell_flow_components_build(graph, reached, &components);
  return shell_flow_label_repeat_components(graph, &components, labels);
}

_Static_assert(sizeof(shell_flow_scalar_origin_event_t) <= 16u,
               "the in-place history permutation fits the existing record");
_Static_assert(SHELL_MAX_GROUPS <= 64u, "one bit per admitted scalar variable");
_Static_assert(SHELL_SAIR_MAX_OPERATIONS <= UINT16_MAX,
               "assignment events fit the compact offset and index types");

static SHELL_NONNULL(1, 3) int scalar_origin_name_compare(
    const shell_flow_scalar_origin_index_t *index, unsigned variable,
    const char *name, size_t length) {
  size_t stored = index->lengths[variable];
  if (stored != length)
    return stored < length ? -1 : 1;
  return memcmp(index->names[variable], name, length);
}

uint64_t
shell_flow_scalar_origin_bit(const shell_flow_scalar_origin_index_t *index,
                             const char *name, size_t length) {
  unsigned lo = 0, hi = index->name_count;
  while (lo < hi) {
    unsigned mid = lo + (hi - lo) / 2u;
    unsigned variable = index->sorted[mid];
    int cmp = scalar_origin_name_compare(index, variable, name, length);
    if (!cmp)
      return UINT64_C(1) << variable;
    if (cmp < 0)
      lo = mid + 1u;
    else
      hi = mid;
  }
  return 0;
}

static SHELL_NONNULL(1, 3) void scalar_origin_name(
    shell_flow_scalar_origin_index_t *index, unsigned variable,
    const char *name, uint32_t length) {
  index->names[variable] = name;
  index->lengths[variable] = length;
  unsigned pos = index->name_count++;
  while (pos && scalar_origin_name_compare(index, index->sorted[pos - 1u], name,
                                           length) > 0) {
    index->sorted[pos] = index->sorted[pos - 1u];
    --pos;
  }
  index->sorted[pos] = (uint8_t)variable;
}

typedef struct {
  uint64_t copies, if_set, if_nonempty;
} scalar_origin_reads_t;

/* A composition owns only its immediately preceding reads; other kinds
 * (including predicate and arithmetic reads) are not byte-copy evidence. */
static SHELL_NONNULL(1) scalar_origin_reads_t scalar_origin_composition_reads(
    const shell_flow_scalar_origin_index_t *index, uint32_t position) {
  scalar_origin_reads_t reads = {0};
  const shell_sair_operation_t *ops = index->dep->sair_operations;
  /* Whole-fragment reads can consume this already published output shape.
   * Do not compare bytes or run the transform in the origin analysis. */
  bool output = ops[position].value_kind == SHELL_SAIR_VALUE_EXACT &&
                ops[position].value_len != 0;
  uint32_t retained_fragments = ops[position].index;
  while (position && ops[position - 1u].kind == SHELL_SAIR_SCALAR_READ) {
    const shell_sair_operation_t *read = &ops[--position];
    bool retained =
        read->index && (retained_fragments & (1u << (read->index - 1u)));
    if ((!read->detail && !retained) ||
        (read->detail == SHELL_SAIR_READ_COPY_IF_OUTPUT && !output))
      continue;
    uint64_t variable =
        shell_flow_scalar_origin_bit(index, read->value, read->value_len);
    if (retained || read->detail == SHELL_SAIR_READ_COPY ||
        read->detail == SHELL_SAIR_READ_COPY_IF_OUTPUT)
      reads.copies |= variable;
    else if (read->detail == SHELL_SAIR_READ_COPY_IF_SET)
      reads.if_set |= variable;
    else if (read->detail == SHELL_SAIR_READ_COPY_IF_NONEMPTY)
      reads.if_nonempty |= variable;
  }
  return reads;
}
static inline uint64_t scalar_origin_selected_reads(scalar_origin_reads_t reads,
                                                    uint64_t set,
                                                    uint64_t nonempty) {
  return reads.copies | (reads.if_set & set) | (reads.if_nonempty & nonempty);
}

static SHELL_NONNULL(2) uint64_t
    scalar_origin_expand(uint64_t direct, const uint64_t *current) {
  uint64_t inherited = direct;
  for (uint64_t left = direct; left; left &= left - 1u)
    inherited |= current[shell_ctz64(left)];
  return inherited;
}

enum { SCALAR_ORIGIN_SET = 1u, SCALAR_ORIGIN_NONEMPTY = 2u };

static inline unsigned scalar_origin_exact_state(bool set, uint32_t length) {
  return set ? SCALAR_ORIGIN_SET | (length ? SCALAR_ORIGIN_NONEMPTY : 0u) : 0u;
}

/* These are lower bounds on the retained entry fact, not guesses about
 * unspecified variables. An excluded literal is not a value length. */
static SHELL_NONNULL(1) unsigned scalar_origin_entry_state(
    const shell_dep_graph_t *dep, unsigned variable) {
  if (variable >= dep->entry_scalar_count)
    return 0;
  const shell_dep_entry_scalar_t *entry = &dep->entry_scalars[variable];
  switch (shell_dep_scalar_fact_category(entry->kind)) {
  case SHELL_DEP_SCALAR_EXACT:
    return scalar_origin_exact_state(entry->value != NULL, entry->value_len);
  case SHELL_DEP_SCALAR_PRESENT:
    return SCALAR_ORIGIN_SET;
  case SHELL_DEP_SCALAR_NONEMPTY:
    return SCALAR_ORIGIN_SET | SCALAR_ORIGIN_NONEMPTY;
  default:
    return 0;
  }
}

void shell_flow_scalar_origin_build(const shell_dep_graph_t *dep,
                                    shell_flow_scalar_origin_event_t *events,
                                    shell_flow_scalar_origin_index_t *out) {
  out->dep = dep;
  out->events = events;
  out->copied_variables = 0;
  out->name_count = 0;
  memset(out->names, 0, sizeof out->names);
  memset(out->offsets, 0, sizeof out->offsets);
  uint64_t set = 0, nonempty = 0;
  for (uint32_t i = 0; i < dep->entry_scalar_count; ++i) {
    const shell_dep_entry_scalar_t *entry = &dep->entry_scalars[i];
    scalar_origin_name(out, i, entry->name, entry->name_len);
    unsigned state = scalar_origin_entry_state(dep, i);
    uint64_t bit = UINT64_C(1) << i;
    if (state & SCALAR_ORIGIN_SET)
      set |= bit;
    if (state & SCALAR_ORIGIN_NONEMPTY)
      nonempty |= bit;
  }
  for (uint32_t i = 0; i < dep->scalar_assignment_count; ++i) {
    const shell_dep_scalar_assignment_t *event = &dep->scalar_assignments[i];
    unsigned v = event->variable_index;
    if (!out->names[v])
      scalar_origin_name(out, v, event->name, event->name_len);
    ++out->offsets[v + 1u];
  }
  for (unsigned i = 1; i <= SHELL_MAX_GROUPS; ++i)
    out->offsets[i] += out->offsets[i - 1u];

  /* Index by assignment while visiting the journal, so a snapshot can
   * write its future binding directly. Compute final per-name slots from
   * the same assignment census; permute in place when all links are dead. */
  uint16_t next[SHELL_MAX_GROUPS];
  memcpy(next, out->offsets, sizeof next);
  for (uint32_t i = 0; i < dep->scalar_assignment_count; ++i) {
    unsigned v = dep->scalar_assignments[i].variable_index;
    events[i] = (shell_flow_scalar_origin_event_t){.assignment = (uint16_t)i,
                                                   .sorted_slot = next[v]++};
  }
  uint64_t current[SHELL_MAX_GROUPS] = {0};
  /* Save only the positive origin of each reached local shadow.
   * Restored bytes retain the preceding binding's origins, not those
   * of the local value or the declaration's textual RHS. */
  uint64_t local_origins[SHELL_MAX_GROUPS * SHELL_SAIR_MAX_ACTIVE_FUNCTIONS];
  unsigned local_count = 0;
  uint32_t remaining = dep->scalar_assignment_count;
  for (uint32_t i = 0; remaining; ++i) {
    const shell_sair_operation_t *op = &dep->sair_operations[i];
    if (op->kind == SHELL_SAIR_VALUE_COMPOSITION && op->detail) {
      scalar_origin_reads_t reads = scalar_origin_composition_reads(out, i);
      uint64_t direct = scalar_origin_selected_reads(reads, set, nonempty);
      events[op->detail - 1u].inherited = scalar_origin_expand(direct, current);
      continue;
    }
    if (op->kind == SHELL_SAIR_LOCAL_SAVE) {
      local_origins[local_count++] = current[op->index];
      continue;
    }
    if (op->kind != SHELL_SAIR_SCALAR_ASSIGNMENT &&
        op->kind != SHELL_SAIR_LOCAL_RESTORE &&
        op->kind != SHELL_SAIR_LOCAL_BINDING &&
        op->kind != SHELL_SAIR_PRINTF_STORE &&
        op->kind != SHELL_SAIR_ARITHMETIC_STORE &&
        op->kind != SHELL_SAIR_ARITHMETIC_FOR_STORE &&
        op->kind != SHELL_SAIR_GETOPTS_STORE)
      continue;
    const shell_dep_scalar_assignment_t *event =
        &dep->scalar_assignments[op->index];
    unsigned v = event->variable_index;
    /* An explicit nonempty RHS immediately precedes its assignment. An
     * unrelated for-list composition has its own forward link instead. */
    uint64_t direct = 0;
    if (i) {
      const shell_sair_operation_t *rhs = op - 1;
      if (rhs->kind == SHELL_SAIR_VALUE_COMPOSITION && !rhs->detail &&
          rhs->value_kind == SHELL_SAIR_VALUE_EXACT &&
          rhs->source_offset == op->source_offset + event->name_len + 1u &&
          rhs->source_length + event->name_len + 1u == op->source_length) {
        scalar_origin_reads_t reads =
            scalar_origin_composition_reads(out, i - 1u);
        direct = scalar_origin_selected_reads(reads, set, nonempty);
      }
    }
    if (op->kind == SHELL_SAIR_PRINTF_STORE && i) {
      const shell_sair_operation_t *command = &dep->sair_operations[i - 1u];
      const shell_dep_cmd_t *cmd = &dep->nodes[command->index].cmd;
      for (uint32_t q = shell_sair_observation_begin(dep, i - 1u); q < i - 1u;
           ++q) {
        const shell_sair_operation_t *value = &dep->sair_operations[q];
        if (value->kind != SHELL_SAIR_VALUE_COMPOSITION)
          continue;
        for (unsigned t = 4u; t < cmd->token_count; ++t)
          if (value->source_offset ==
                  (size_t)(cmd->tokens[t] - dep->sair_source) &&
              value->source_length == cmd->token_lens[t]) {
            scalar_origin_reads_t reads =
                scalar_origin_composition_reads(out, q);
            direct |= scalar_origin_selected_reads(reads, set, nonempty);
            break;
          }
      }
    }
    uint64_t inherited = op->kind == SHELL_SAIR_LOCAL_RESTORE
                             ? local_origins[--local_count]
                         : op->kind == SHELL_SAIR_LOCAL_BINDING
                             ? (event->value ? current[v] : 0u)
                             : events[op->index].inherited |
                                   scalar_origin_expand(direct, current);
    current[v] = inherited;
    uint64_t bit = UINT64_C(1) << v;
    if (event->value)
      set |= bit;
    else
      set &= ~bit;
    if (event->value_len)
      nonempty |= bit;
    else
      nonempty &= ~bit;
    if (inherited)
      out->copied_variables |= bit;
    --remaining;
    events[op->index].inherited = inherited;
  }
  for (uint32_t i = 0; i < dep->scalar_assignment_count; ++i)
    while (events[i].sorted_slot != i) {
      uint16_t slot = events[i].sorted_slot;
      shell_flow_scalar_origin_event_t displaced = events[slot];
      events[slot] = events[i];
      events[i] = displaced;
    }
}

/* Find the reached assignment at this occurrence in the existing per-name
 * history. The caller can inspect its value facts and ancestry together. */
static SHELL_NONNULL(1) uint16_t
    scalar_origin_latest_slot(const shell_flow_scalar_origin_index_t *index,
                              unsigned v, uint32_t ordinal) {
  ORIGIN_WORK(SHELLSPLIT_TEST_WORK_ORIGIN_HISTORY_SEARCH);
  unsigned start = index->offsets[v];
  unsigned lo = start, hi = index->offsets[v + 1u];
  while (lo < hi) {
    unsigned mid = lo + (hi - lo) / 2u;
    uint16_t assignment = index->events[mid].assignment;
    if (index->dep->scalar_assignments[assignment].before_ordinal <= ordinal)
      lo = mid + 1u;
    else
      hi = mid;
  }
  return lo == start ? UINT16_MAX : (uint16_t)(lo - 1u);
}

static SHELL_NONNULL(1, 2) const shell_flow_scalar_origin_event_t
    *scalar_origin_view_latest(const shell_flow_scalar_origin_index_t *index,
                               shell_flow_scalar_origin_view_t *view,
                               unsigned v, uint32_t ordinal) {
  /* Variable IDs are dense. A small direct-mapped cache bounds both storage
   * and work even when argument words jointly reference every variable.
   * Cache a missing assignment too: entry facts are fixed at this owner. */
  unsigned cell = v % SHELL_FLOW_SCALAR_ORIGIN_HISTORY_CELLS;
  uint8_t key = (uint8_t)(v + 1u);
  if (view->history_key[cell] != key) {
    view->history_slot[cell] = scalar_origin_latest_slot(index, v, ordinal);
    view->history_key[cell] = key;
  }
  uint16_t slot = view->history_slot[cell];
  return slot == UINT16_MAX ? NULL : &index->events[slot];
}

uint64_t
shell_flow_scalar_origin_before(const shell_flow_scalar_origin_index_t *index,
                                uint64_t variable, uint32_t ordinal) {
  /* A name with no copied version requires no binary search. */
  if (!(index->copied_variables & variable))
    return 0;
  uint16_t slot =
      scalar_origin_latest_slot(index, shell_ctz64(variable), ordinal);
  return slot == UINT16_MAX ? 0 : index->events[slot].inherited;
}

/* Resolve every distinct name at most once, using the same latest event
 * for its value state and its transitive ancestry. An unconditional name
 * without any copied version still avoids the history search. */
static SHELL_NONNULL(1, 2) uint64_t
    scalar_origin_argument_reads(const shell_flow_scalar_origin_index_t *index,
                                 shell_flow_scalar_origin_view_t *view,
                                 uint32_t composition, uint32_t ordinal) {
  scalar_origin_reads_t reads =
      scalar_origin_composition_reads(index, composition);
  uint64_t guarded = (reads.if_set | reads.if_nonempty) & ~reads.copies;
  uint64_t pending = guarded | (reads.copies & index->copied_variables);
  uint64_t origins = reads.copies;
  for (; pending; pending &= pending - 1u) {
    unsigned v = shell_ctz64(pending);
    uint64_t bit = UINT64_C(1) << v;
    const shell_flow_scalar_origin_event_t *event =
        scalar_origin_view_latest(index, view, v, ordinal);
    if (guarded & bit) {
      unsigned state =
          event
              ? scalar_origin_exact_state(
                    index->dep->scalar_assignments[event->assignment].value !=
                        NULL,
                    index->dep->scalar_assignments[event->assignment].value_len)
              : scalar_origin_entry_state(index->dep, v);
      uint32_t condition = reads.if_set & bit
                               ? SHELL_SAIR_READ_COPY_IF_SET
                               : SHELL_SAIR_READ_COPY_IF_NONEMPTY;
      if (!shell_sair_scalar_read_copies(condition, state & SCALAR_ORIGIN_SET,
                                         state & SCALAR_ORIGIN_NONEMPTY))
        continue;
    }
    origins |= bit | (event ? event->inherited : 0u);
  }
  return origins;
}

/* Seek once by ordinal, then disambiguate owners in the same segment.
 * Predicate and argument records can share that ordinal. */
static SHELL_NONNULL(1) uint16_t
    scalar_origin_command_operation(const shell_dep_graph_t *dep,
                                    uint32_t owner, uint32_t ordinal) {
  const shell_sair_operation_t *ops = dep->sair_operations;
  uint32_t lo = 0, hi = dep->sair_operation_count;
  while (lo < hi) {
    uint32_t mid = lo + (hi - lo) / 2u;
    if (ops[mid].before_ordinal < ordinal)
      lo = mid + 1u;
    else
      hi = mid;
  }
  /* A segment may contain several commands; the owner, not the ordinal
   * alone, selects the argument observations. */
  for (uint32_t i = lo;
       i < dep->sair_operation_count && ops[i].before_ordinal == ordinal; ++i) {
    if (ops[i].kind == SHELL_SAIR_COMMAND_OCCURRENCE && ops[i].index == owner)
      return (uint16_t)i;
  }
  return UINT16_MAX;
}

_Static_assert(SHELL_DEP_MAX_NODES <= UINT8_MAX + 1u &&
                   SHELL_DEP_MAX_TOKENS <= UINT8_MAX + 1u,
               "origin view owners and tokens fit a byte");

void shell_flow_scalar_origin_open(
    const shell_flow_scalar_origin_index_t *index, uint32_t owner,
    shell_flow_scalar_origin_view_t *view) {
  ORIGIN_WORK(SHELLSPLIT_TEST_WORK_ORIGIN_COMMAND_OPEN);
  const shell_dep_graph_t *dep = index->dep;
  uint16_t end = scalar_origin_command_operation(
      dep, owner, dep->nodes[owner].execution_ordinal);
  uint16_t first = end == UINT16_MAX
                       ? UINT16_MAX
                       : (uint16_t)shell_sair_observation_begin(dep, end);
  *view = (shell_flow_scalar_origin_view_t){
      .first = first, .end = end, .cursor = first, .owner = (uint8_t)owner};
}

bool shell_flow_scalar_origin_view_argument(
    const shell_flow_scalar_origin_index_t *index,
    shell_flow_scalar_origin_view_t *view, uint32_t token, uint64_t *origins) {
  const shell_dep_graph_t *dep = index->dep;
  const shell_dep_node_t *node = &dep->nodes[view->owner];
  const shell_dep_cmd_t *cmd = &node->cmd;
  /* Validated command observations put argv words in lexical token order
   * before redirection and predicate records. Only a hit advances the
   * borrowed cursor; a literal or unmodeled word must not hide a later hit. */
  uint32_t start = view->first;
  if (view->last_token && token >= view->last_token)
    start = view->cursor + (token > view->last_token);
  uintptr_t target = (uintptr_t)cmd->tokens[token];
  for (uint32_t j = start; j < view->end; ++j) {
    ORIGIN_WORK(SHELLSPLIT_TEST_WORK_ORIGIN_WORD_SCAN);
    const shell_sair_operation_t *op = &dep->sair_operations[j];
    if (op->kind != SHELL_SAIR_VALUE_COMPOSITION)
      continue;
    /* A later argv word rules out this token. If this is already a
     * redirection observation, all argv observations have been read. */
    uintptr_t source = (uintptr_t)(dep->sair_source + op->source_offset);
    if (source > target)
      break;
    if (source != target || op->value_kind != SHELL_SAIR_VALUE_EXACT ||
        op->source_length != cmd->token_lens[token])
      continue;
    view->cursor = (uint16_t)j;
    view->last_token = (uint8_t)token;
    *origins =
        scalar_origin_argument_reads(index, view, j, node->execution_ordinal);
    return true;
  }
  return false;
}

bool shell_flow_scalar_origin_argument(
    const shell_flow_scalar_origin_index_t *index, uint32_t owner,
    uint32_t token, uint64_t *origins) {
  shell_flow_scalar_origin_view_t view;
  shell_flow_scalar_origin_open(index, owner, &view);
  return shell_flow_scalar_origin_view_argument(index, &view, token, origins);
}
