#include "shell_depgraph.h"

#include <string.h>

/* Classify retained standard output-to-selected-input routes between named
 * simple command occurrences. A collector or group is not an invocation
 * endpoint. */
static SHELL_NONNULL(1, 2) unsigned shell_dep_pipe_stream(
    const shell_dep_graph_t *graph, const shell_dep_edge_t *edge,
    uint32_t target_fd) {
  if (edge->type != SHELL_EDGE_PIPE || edge->target_fd != target_fd ||
      (edge->source_fd != 1 && edge->source_fd != 2))
    return 0;
  const shell_dep_node_t *from = &graph->nodes[edge->from],
                         *to = &graph->nodes[edge->to];
  return from->type == SHELL_NODE_CMD && to->type == SHELL_NODE_CMD &&
                 from->cmd.kind == SHELL_COMMAND_SIMPLE &&
                 to->cmd.kind == SHELL_COMMAND_SIMPLE &&
                 from->cmd.token_count && to->cmd.token_count
             ? edge->source_fd
             : 0;
}

_Static_assert(SHELL_DEP_MAX_EDGES < UINT16_MAX, "pipe edge index width");

void shell_dep_pipe_streams_build_to_fd(const shell_dep_graph_t *graph,
                                        uint32_t target_fd,
                                        shell_dep_pipe_streams_t *out) {
  out->count[0] = out->count[1] = 0;
  for (uint32_t i = 0; i < graph->edge_count; ++i) {
    unsigned stream = shell_dep_pipe_stream(graph, &graph->edges[i], target_fd);
    if (stream) {
      --stream;
      unsigned index = out->count[stream]++;
      unsigned slot = stream ? SHELL_DEP_MAX_EDGES - 1u - index : index;
      out->ids[slot] = (uint16_t)i;
    }
  }
}

void shell_dep_pipe_streams_build(const shell_dep_graph_t *graph,
                                  shell_dep_pipe_streams_t *out) {
  shell_dep_pipe_streams_build_to_fd(graph, 0, out);
}

void shell_dep_pipe_direct_stdin_sources_for_fd(
    const shell_dep_graph_t *graph, const shell_dep_pipe_streams_t *streams,
    unsigned source_fd, uint16_t *out) {
  unsigned lane = source_fd - 1u;
  memset(out, 0, graph->node_count * sizeof(*out));
  for (uint16_t i = 0; i < streams->count[lane]; ++i) {
    uint16_t id = shell_dep_pipe_stream_edge(streams, lane, i);
    const shell_dep_edge_t *edge = &graph->edges[id];
    const shell_dep_cmd_t *producer = &graph->nodes[edge->from].cmd,
                          *consumer = &graph->nodes[edge->to].cmd;
    if (!out[edge->to] && consumer->pipe_stdin_source == edge->from &&
        consumer->pipe_stdin_target == edge->to &&
        (lane || (producer->pipe_stdout_source == edge->from &&
                  producer->pipe_stdout_target == edge->to)))
      out[edge->to] = (uint16_t)(id + 1u);
  }
}

void shell_dep_pipe_direct_stdin_sources(
    const shell_dep_graph_t *graph, const shell_dep_pipe_streams_t *streams,
    uint16_t *out) {
  shell_dep_pipe_direct_stdin_sources_for_fd(graph, streams, 1, out);
}

/* For each indexed edge, find the earliest opposite stream edge with
 * identical directed endpoints. Zero denotes no opposite edge; a nonzero
 * slot is a graph edge ID plus one. Other slots are not initialized.
 * A source-owner census and reused target row keep this O(V + E). */
void shell_dep_pipe_stream_mates(const shell_dep_graph_t *graph,
                                 const shell_dep_pipe_streams_t *streams,
                                 uint16_t *mate) {
  /* A graph with one populated stream cannot have any mates. In that case
   * only the occupied output slots need writes, without owner grouping. */
  if (!streams->count[0] || !streams->count[1]) {
    unsigned stream = streams->count[1] != 0;
    for (uint16_t i = 0; i < streams->count[stream]; ++i)
      mate[shell_dep_pipe_stream_edge(streams, stream, i)] = 0;
    return;
  }
  uint16_t head[SHELL_DEP_MAX_NODES] = {0};
  uint16_t link[SHELL_DEP_MAX_EDGES];
  for (unsigned stream = 0; stream < 2; ++stream) {
    for (uint16_t i = 0; i < streams->count[stream]; ++i) {
      uint16_t id = shell_dep_pipe_stream_edge(streams, stream, i);
      uint32_t from = graph->edges[id].from;
      link[id] = head[from];
      head[from] = (uint16_t)(id + 1u);
    }
  }

  uint16_t targets[2][SHELL_DEP_MAX_NODES] = {{0}};
  for (uint32_t from = 0; from < graph->node_count; ++from) {
    for (uint16_t key = head[from]; key; key = link[key - 1u]) {
      const shell_dep_edge_t *edge = &graph->edges[key - 1u];
      targets[edge->source_fd - 1u][edge->to] = key;
    }
    for (uint16_t key = head[from]; key; key = link[key - 1u]) {
      const shell_dep_edge_t *edge = &graph->edges[key - 1u];
      uint16_t other = targets[2u - edge->source_fd][edge->to];
      mate[key - 1u] =
          other && graph->edges[other - 1u].from == from ? other : 0;
    }
  }
}
