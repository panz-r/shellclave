/* Private shell_depgraph.c implementation, included after word expansion.
 * Conditional primaries share the test program's state facts. Ordered branch
 * traversal owns expansion reachability; unknown short-circuit decisions use
 * the existing borrowed process guards to preserve possible descriptor effects.
 * Scanner expansion-stop flags record possibilities, not proved runtime
 * failures. These flags alone leave later operands possible under the bounded
 * expansion model.
 */

typedef struct {
  shell_dep_graph_t *graph;
  uint32_t max_nodes, max_edges, cwd_size;
  dep_subgraph_streams_t *streams;
  const char *cwd;
  const shell_dep_limits_t *limits;
  uint32_t depth, owner;
  const dep_parse_context_t *context;
  const shell_conditional_t *condition;
  shell_test_program_t *program;
} dep_condition_context_t;

/* Boolean reachability and semantic coverage are separate. A barrier inside
 * this owner also disqualifies later primaries and operand expansions. */
static SHELL_NONNULL(1) bool dep_condition_qualified(
    const dep_condition_context_t *ctx, bool active, size_t position) {
  return active &&
         !ctx->graph->nodes[ctx->owner].cmd.conditional_arithmetic_unresolved &&
         !dep_coverage_position_blocked(*ctx->context->semantic_barrier,
                                        position) &&
         dep_owner_phase_active(ctx->context, ctx->owner,
                                DEP_SNAPSHOT_BODY_WORD, UINT32_MAX);
}

/* Read documents never carry assignment values. Logical names borrow source,
 * callback payloads or retained decoded operand storage in the graph arena. */
static SHELL_NONNULL(1, 3) void dep_condition_reference(const char *name,
                                                        size_t length,
                                                        void *context) {
  dep_condition_context_t *ctx = context;
  dep_parameter_reads_t reads = {ctx->graph, ctx->owner, ctx->max_nodes,
                                 ctx->max_edges};
  dep_parameter_read(name, length, &reads);
}

/* A unique passive metadata test can carry orientation through neutral
 * short-circuit siblings. A second observed primary erases orientation even
 * when its Boolean is absorbed: the result index must never choose between
 * two retained pathname observations. */
typedef struct {
  bool observed;
  int8_t polarity;
  uint8_t outcomes, all_true, all_false;
} dep_condition_metadata_t;

static int8_t
dep_condition_metadata_certificate(dep_condition_metadata_t observation) {
  if (!observation.outcomes) {
    if (!observation.observed)
      return 0;
    unsigned group = observation.all_true ? SHELL_DEP_TEST_FILE_ALL_TRUE
                                          : SHELL_DEP_TEST_FILE_ALL_FALSE;
    uint8_t lane =
        observation.all_true ? observation.all_true : observation.all_false;
    return lane == DEP_STATUS_MAY_SUCCEED ? (int8_t)group
           : lane == DEP_STATUS_MAY_FAIL  ? -(int8_t)group
                                          : 0;
  }
  int offset = observation.outcomes == DEP_STATUS_MAY_SUCCEED
                   ? SHELL_DEP_TEST_FILE_SUCCESS_ONLY
               : observation.outcomes == DEP_STATUS_MAY_FAIL
                   ? SHELL_DEP_TEST_FILE_FAILURE_ONLY
                   : 0;
  return observation.polarity < 0 ? observation.polarity - offset
                                  : observation.polarity + offset;
}

static dep_condition_metadata_t
dep_condition_metadata_negate(dep_condition_metadata_t observation) {
  observation.polarity = -observation.polarity;
  observation.outcomes = shell_status_invert(observation.outcomes);
  observation.all_true = shell_status_invert(observation.all_true);
  observation.all_false = shell_status_invert(observation.all_false);
  return observation;
}

static dep_condition_metadata_t
dep_condition_metadata_primary(const shell_conditional_primary_t *primary,
                               bool covered, bool known) {
  if (!covered)
    return (dep_condition_metadata_t){0};
  bool unary = shell_conditional_file(primary->predicate);
  bool comparison = shell_dep_conditional_file_comparison(primary->predicate);
  int8_t kind = unary        ? SHELL_DEP_TEST_FILE_UNARY
                : comparison ? SHELL_DEP_TEST_FILE_COMPARISON
                             : 0;
  uint8_t truth =
      primary->negated ? DEP_STATUS_MAY_FAIL : DEP_STATUS_MAY_SUCCEED;
  return (dep_condition_metadata_t){
      .observed = kind != 0,
      .polarity = primary->negated ? -kind : kind,
      .outcomes = !known && kind ? DEP_STATUS_EITHER : 0,
      .all_true = !known && kind ? truth : 0,
      .all_false = !known && kind ? shell_status_invert(truth) : 0,
  };
}

static dep_condition_metadata_t
dep_condition_metadata_join(dep_condition_metadata_t left,
                            dep_condition_metadata_t right, uint8_t left_status,
                            uint8_t right_status, uint8_t enter) {
  if (!(left_status & enter))
    return left;
  /* The non-short-circuit outcome implies that both sides returned in
   * the enter lane: true for &&, false for ||. No corresponding claim
   * follows from the skipped lane when both sides contain observations. */
  uint8_t all_true = shell_dep_metadata_joint_lane(
      left.observed, left.all_true, right.observed, right.all_true, enter);
  uint8_t all_false = shell_dep_metadata_joint_lane(
      left.observed, left.all_false, right.observed, right.all_false, enter);
  if (left.observed && right.observed)
    return (dep_condition_metadata_t){
        .observed = true,
        .all_true = all_true,
        .all_false = all_false,
    };
  uint8_t skip = shell_status_invert(enter);
  if (left.observed) {
    /* The enter outcome must come through that same left outcome. The
     * skipped outcome can also come from the right, which would generally
     * establish the opposite metadata fact, so do not credit it then. */
    uint8_t both = ((right_status & enter) ? enter : 0) |
                   ((right_status & skip) ? 0 : skip);
    left.outcomes &= both;
    left.all_true &= both;
    left.all_false &= both;
    return left;
  }
  /* If the left can short-circuit, the skip lane has a path on which the
   * right metadata operation never occurs. */
  uint8_t evaluated = (left_status & skip) ? enter : DEP_STATUS_EITHER;
  right.outcomes &= evaluated;
  right.all_true &= evaluated;
  right.all_false &= evaluated;
  return right;
}

/* Completion follows the last primary in this subtree, including skipped
 * primaries. Carry its parsed boundary through the existing traversal so guard
 * release precedes later operands without rescanning or reordering events. */
typedef struct {
  uint32_t end;
  uint16_t file_edge; /* Graph edge ID plus one, or zero. */
  uint8_t status;
  bool covered, intrinsic;
  dep_condition_metadata_t metadata;
} dep_condition_result_t;

static SHELL_NONNULL(1, 2) const dep_process_guard_t *dep_condition_guard(
    dep_condition_context_t *ctx, const char *source,
    const dep_process_guard_t *parent) {
  dep_process_route_map_t *map = ctx->context->process_routes;
  uint32_t candidate = map->guard_count + 1;
  uint32_t match = dep_avl_intern(map->guard_index, &map->guard_root, candidate,
                                  map->guard_capacity,
                                  dep_process_guard_compare, map, source);
  if (!match)
    return NULL;
  if (match == candidate) {
    DEP_METADATA_EVENT(SHELLSPLIT_TEST_WORK_GUARD_BOOKKEEPING);
    map->guards[map->guard_count++] =
        (dep_process_guard_t){.source = source,
                              .parent = parent,
                              .depth = parent ? parent->depth + 1 : 1};
  }
  return &map->guards[match - 1];
}
/* A literal -R consults a variable's nameref attribute without
 * dereferencing its target. Keep -v name outside the certificate; ordinary
 * presence can consult indirect state. Unresolved arithmetic may error. */
static bool dep_condition_flow_primary(shell_conditional_predicate_t predicate,
                                       bool known) {
  return predicate != SHELL_CONDITIONAL_VARIABLE_SET &&
         (known || shell_conditional_file(predicate) ||
          shell_dep_conditional_file_comparison(predicate) ||
          predicate == SHELL_CONDITIONAL_TERMINAL ||
          predicate == SHELL_CONDITIONAL_OPTION_SET ||
          predicate == SHELL_CONDITIONAL_POSITIONAL_SET ||
          predicate == SHELL_CONDITIONAL_VARIABLE_NAMEREF ||
          predicate == SHELL_CONDITIONAL_DECIMAL_CAPTURE ||
          shell_conditional_order(predicate));
}

typedef struct {
  const shell_conditional_primary_t *primary;
  const dep_process_guard_t *guard;
  shell_conditional_value_t values[2];
  dep_file_comparison_operand_t operands[2];
  dep_expansion_operation_t expansion;
  shell_source_stack_mark_t expansion_mark;
  uint16_t index;
  unsigned operand;
  bool active, keep_literal, arithmetic_unresolved, expansion_pending,
      initialized;
} dep_condition_primary_operation_t;

static SHELL_NONNULL(1, 2) void dep_condition_primary_begin(
    dep_condition_primary_operation_t *operation,
    const dep_condition_context_t *ctx, uint16_t index, bool active,
    bool keep_literal, const dep_process_guard_t *guard) {
  memset(operation, 0, sizeof(*operation));
  operation->primary = &ctx->condition->nodes[index].primary;
  operation->guard = guard;
  operation->index = index;
  operation->active = active;
  operation->keep_literal = keep_literal;
  operation->initialized = true;
}

static SHELL_NONNULL(1, 2, 3, 4) shell_dep_error_t
    dep_condition_primary_run(dep_condition_primary_operation_t *operation,
                              dep_condition_context_t *ctx,
                              dep_condition_result_t *result, bool *yielded) {
  const shell_conditional_primary_t *primary = operation->primary;
  *yielded = false;
  while (operation->operand < primary->operand_count) {
    unsigned i = operation->operand;
    dep_file_comparison_operand_t *operand = &operation->operands[i];
    if (!operation->expansion_pending) {
      operand->source = (dep_token_t){ctx->context->cmd + primary->operands[i],
                                      (uint32_t)primary->operand_lengths[i]};
      /* The parser certified both immutable spans. The regex RHS is not an
       * ordinary shell word containing glob or substitution operands. */
      if (primary->predicate == SHELL_CONDITIONAL_DECIMAL_CAPTURE) {
        ++operation->operand;
        continue;
      }
      bool reached =
          dep_condition_qualified(ctx, operation->active, primary->operands[i]);
      if (reached && !shell_conditional_name_query(primary->predicate)) {
        shell_dep_error_t error = dep_resolve_word(
            ctx->graph, ctx->context, &operand->source, ctx->cwd, ctx->owner,
            shell_conditional_numeric(primary->predicate)
                ? SHELL_EXPAND_WORD_CONDITIONAL_ARITHMETIC
                : SHELL_EXPAND_WORD_CONDITIONAL,
            true, UINT32_MAX, &operand->value);
        if (error != SHELL_DEP_OK)
          return error;
        const shell_dep_word_value_t *value = operand->value;
        operand->dynamic =
            value ? value->dynamic
                  : shell_conditional_word_dynamic(operand->source.start,
                                                   operand->source.len);
        if (value && value->resolved)
          operation->values[i] = (shell_conditional_value_t){
              value->first, value->first_length, true};
        if (!shell_conditional_numeric(primary->predicate) &&
            (!value || !value->resolved) && operand->dynamic)
          ctx->graph->nodes[ctx->owner].cmd.conditional_unresolved = true;
        if (!shell_conditional_visit_parameters(operand->source.start,
                                                operand->source.len,
                                                dep_condition_reference, ctx))
          return SHELL_DEP_ETRUNC;
        if (shell_conditional_numeric(primary->predicate)) {
          shell_arithmetic_scalar_result_t source_facts =
              shell_conditional_arithmetic_operand(
                  operand->source.start, operand->source.len, NULL, 0, false,
                  dep_condition_reference, ctx);
          bool unresolved =
              !operation->values[i].known &&
              (source_facts.references || source_facts.unresolved);
          if (!operation->values[i].known && source_facts.unresolved)
            ctx->graph->nodes[ctx->owner].cmd.conditional_unresolved = true;
          operation->arithmetic_unresolved |= unresolved;
        }
      }
      operation->expansion_mark = shell_source_stack_mark();
      shell_dep_error_t error = dep_expansion_operation_begin(
          &operation->expansion, &operand->source, ctx->cwd, ctx->context,
          ctx->owner, UINT32_MAX, DEP_SNAPSHOT_BODY_WORD, ctx->owner,
          DEP_SUBST_SHELL_WORD, false, !reached, operation->guard);
      if (error != SHELL_DEP_OK) {
        dep_expansion_walk_end(&operation->expansion.walk, ctx->context);
        shell_source_stack_rewind(operation->expansion_mark);
        return error;
      }
      operation->expansion_pending = true;
    }
    shell_dep_error_t error = dep_expansion_operation_run(
        &operation->expansion, ctx->graph, ctx->max_nodes, ctx->max_edges,
        ctx->cwd_size, ctx->streams, ctx->context, yielded);
    if (error != SHELL_DEP_OK || *yielded)
      return error;
    dep_expansion_walk_end(&operation->expansion.walk, ctx->context);
    shell_source_stack_rewind(operation->expansion_mark);
    operation->expansion_pending = false;
    operation->operand++;
  }
  result->end = (uint32_t)primary->end;
  /* Bash expands both operands before interpreting either arithmetic
   * value. The coverage barrier starts after those visible effects. */
  shell_dep_cmd_t *owner = &ctx->graph->nodes[ctx->owner].cmd;
  shell_dep_scalar_length_test_t length_test;
  unsigned positional_index, positional_indices[2];
  uint8_t exact_status;
  bool equal_on_success;
  if (operation->arithmetic_unresolved &&
      !shell_dep_scalar_length_test(owner, &length_test) &&
      !shell_dep_positional_length_test(owner, &length_test,
                                        &positional_index) &&
      !shell_dep_positional_length_pair(owner, &length_test,
                                        positional_indices) &&
      !shell_dep_exact_status_guard(owner, &exact_status, &equal_on_success)) {
    owner->conditional_arithmetic_unresolved = true;
    dep_record_arithmetic_status(ctx->graph);
    shell_test_forget_condition_presence(ctx->program);
    dep_lower_coverage_boundary(ctx->context, (uint32_t)primary->end);
  }
  /* A nested substitution can introduce a barrier while expanding either
   * operand. Recheck coverage before publishing predicate observations. */
  bool qualified =
      dep_condition_qualified(ctx, operation->active, primary->end);
  if (operation->active && !qualified)
    shell_test_forget_condition_presence(ctx->program);
  result->file_edge = 0;
  if (qualified) {
    uint32_t first_edge = ctx->graph->edge_count;
    uint8_t comparison =
        shell_dep_conditional_file_comparison(primary->predicate);
    if (comparison) {
      for (unsigned i = 0; i < 2; ++i) {
        if (operation->values[i].known)
          operation->operands[i].empty = operation->values[i].length == 0;
        else if (!operation->operands[i].dynamic) {
          bool static_empty;
          operation->operands[i].empty =
              shell_conditional_static_empty(
                  operation->operands[i].source.start,
                  operation->operands[i].source.len, &static_empty) &&
              static_empty;
        }
      }
      dep_add_file_comparison(ctx->graph, ctx->max_nodes, ctx->max_edges,
                              ctx->owner, operation->operands, comparison,
                              ctx->context->unresolved_paths);
    } else
      dep_observe_conditional_file(
          ctx->graph, ctx->context, ctx->max_nodes, ctx->max_edges, ctx->owner,
          &operation->operands[0].source, operation->operands[0].value,
          primary->predicate);
    if (ctx->graph->edge_count > first_edge)
      result->file_edge = (uint16_t)(first_edge + 1u);
  }
  /* A wholly skipped condition can have an intrinsic literal result.
   * Keep it without resolving words or registering dependency observations.
   * Do not enable this mode for a skipped arm of an active condition. */
  bool literal_only =
      operation->keep_literal &&
      (shell_conditional_numeric(primary->predicate) ||
       primary->predicate == SHELL_CONDITIONAL_STRING_NONEMPTY ||
       primary->predicate == SHELL_CONDITIONAL_STRING_EMPTY ||
       primary->predicate == SHELL_CONDITIONAL_STRING_EQUAL ||
       primary->predicate == SHELL_CONDITIONAL_STRING_NOT_EQUAL ||
       primary->predicate == SHELL_CONDITIONAL_PATTERN_MATCH ||
       primary->predicate == SHELL_CONDITIONAL_PATTERN_NOT_MATCH ||
       primary->predicate == SHELL_CONDITIONAL_DECIMAL_CAPTURE);
  for (unsigned i = 0; i < primary->operand_count && literal_only; ++i)
    literal_only = !shell_conditional_word_dynamic(
        operation->operands[i].source.start, operation->operands[i].source.len);
  bool truth = false;
  bool known;
  if ((qualified || literal_only) &&
      primary->predicate == SHELL_CONDITIONAL_DECIMAL_CAPTURE) {
    shell_decimal_capture_t capture;
    const char *source = ctx->context->cmd;
    shell_decimal_capture_result_t match =
        shell_conditional_source_decimal_capture(
            source + primary->operands[1], primary->operand_lengths[1],
            source + primary->operands[0], primary->operand_lengths[0],
            ctx->limits->entry_character_mode ==
                SHELL_DEP_ENTRY_CHARACTERS_C_POSIX,
            &capture);
    bool matched = match == SHELL_DECIMAL_CAPTURE_MATCH;
    known = match != SHELL_DECIMAL_CAPTURE_UNCOVERED;
    truth = matched != primary->negated;
    if (matched) {
      uint8_t *bounds =
          ctx->graph->nodes[ctx->owner].cmd.conditional_capture_bounds;
      bounds[0] = (uint8_t)capture.whole_start;
      bounds[1] = (uint8_t)capture.whole_end;
      bounds[2] = (uint8_t)capture.group_start;
      bounds[3] = (uint8_t)capture.group_end;
    }
  } else {
    known = literal_only && shell_conditional_numeric(primary->predicate)
                ? shell_conditional_evaluate_intrinsic_numeric(
                      ctx->context->cmd, primary, &truth)
                : (qualified || literal_only) &&
                      shell_conditional_evaluate(
                          ctx->context->cmd, primary, operation->values, &truth,
                          SHELL_BASH_OPTION_CLEAN_DEPENDENCY);
  }
  result->intrinsic = literal_only && known;
  result->covered = qualified && !operation->operands[0].dynamic &&
                    !operation->operands[1].dynamic &&
                    dep_condition_flow_primary(primary->predicate, known);
  result->metadata =
      dep_condition_metadata_primary(primary, result->covered, known);
  /* Known comparisons with empty operands can retain structural edges
   * even when a later lowering pass removes their execution certificate. */
  if (known || !result->covered)
    result->file_edge = 0;
  shell_test_set_condition_result(ctx->program, operation->index, known, truth);
  if (shell_source_scratch_exhausted())
    return SHELL_DEP_ETRUNC;
  if (shell_conditional_name_query(primary->predicate) && qualified) {
    const shell_test_value_t *name = &ctx->program->words[operation->index];
    if (name->known && shell_word_scalar_name(name->value, name->value_length))
      dep_condition_reference(name->value, name->value_length, ctx);
    if (ctx->graph->status & SHELL_DEP_STATUS_TRUNCATED)
      return SHELL_DEP_ETRUNC;
    if (primary->predicate == SHELL_CONDITIONAL_VARIABLE_SET)
      return dep_test_body_status_at(ctx->graph, ctx->streams, ctx->context,
                                     ctx->owner, operation->index, true,
                                     &result->status);
  }
  result->status = known ? truth ? DEP_STATUS_MAY_SUCCEED : DEP_STATUS_MAY_FAIL
                         : DEP_STATUS_EITHER;
  return SHELL_DEP_OK;
}

typedef enum {
  DEP_CONDITION_LEFT,
  DEP_CONDITION_RIGHT,
  DEP_CONDITION_GUARDED_RIGHT,
} dep_condition_step_t;

typedef struct dep_condition_frame {
  struct dep_condition_frame *parent;
  shell_source_stack_mark_t mark;
  const dep_process_guard_t *guard;
  const shell_condition_node_t *node;
  uint16_t index;
  dep_condition_step_t step;
  bool active, left_covered, left_intrinsic;
  uint8_t left_status;
  dep_condition_metadata_t left_metadata;
} dep_condition_frame_t;

typedef struct {
  dep_condition_context_t context;
  dep_condition_result_t result;
  dep_condition_primary_operation_t primary;
  dep_condition_frame_t *top;
  shell_source_stack_mark_t base;
  const dep_process_guard_t *guard;
  uint16_t first_primary[SHELL_CONDITIONAL_MAX_NODES];
  uint16_t file_edge[SHELL_CONDITIONAL_MAX_NODES];
  uint8_t status[SHELL_CONDITIONAL_MAX_NODES];
  uint16_t index;
  bool active, keep_literal;
} dep_condition_operation_t;

static SHELL_NONNULL(1, 2) void dep_condition_operation_begin(
    dep_condition_operation_t *operation,
    const dep_condition_context_t *context, uint16_t index, bool active,
    const dep_process_guard_t *guard) {
  memset(operation, 0, sizeof(*operation));
  operation->context = *context;
  operation->index = index;
  operation->active = active;
  operation->keep_literal =
      !active && !context->depth &&
      !context->graph->nodes[context->owner].cmd.has_redirections;
  operation->guard = guard;
  operation->base = shell_source_stack_mark();
  /* The parser appends each operator after its children. Index each
   * subtree's first primary once for short-circuit guard creation. */
  for (uint16_t i = 0; i < context->condition->count; ++i) {
    DEP_METADATA_WORK(SHELLSPLIT_TEST_WORK_GUARD_BOOKKEEPING);
    const shell_condition_node_t *node = &context->condition->nodes[i];
    operation->first_primary[i] = node->operation == SHELL_CONDITION_PRIMARY
                                      ? i
                                      : operation->first_primary[node->left];
  }
}

static SHELL_NONNULL(1, 2, 3) shell_dep_error_t
    dep_condition_operation_run(dep_condition_operation_t *operation,
                                bool *yielded, dep_condition_result_t *result) {
  dep_condition_context_t *ctx = &operation->context;
  const shell_conditional_t *condition = ctx->condition;
  shell_dep_error_t error = SHELL_DEP_OK;
  *yielded = false;
  for (;;) {
    if (!operation->primary.initialized) {
      const shell_condition_node_t *node = &condition->nodes[operation->index];
      if (node->operation != SHELL_CONDITION_PRIMARY) {
        shell_source_stack_mark_t mark = shell_source_stack_mark();
        dep_condition_frame_t *frame = shell_source_stack_push(
            sizeof(*frame), _Alignof(dep_condition_frame_t));
        if (!frame)
          return SHELL_DEP_EWORKSPACE;
        *frame = (dep_condition_frame_t){.parent = operation->top,
                                         .mark = mark,
                                         .guard = operation->guard,
                                         .node = node,
                                         .index = operation->index,
                                         .step = DEP_CONDITION_LEFT,
                                         .active = operation->active};
        operation->top = frame;
        operation->index = node->left;
        continue;
      }
      dep_condition_primary_begin(&operation->primary, ctx, operation->index,
                                  operation->active, operation->keep_literal,
                                  operation->guard);
    }
    error = dep_condition_primary_run(&operation->primary, ctx,
                                      &operation->result, yielded);
    if (error != SHELL_DEP_OK || *yielded)
      return error;
    operation->primary.initialized = false;
    operation->status[operation->index] = operation->result.status;
    operation->file_edge[operation->index] = operation->result.file_edge;

    bool descend = false;
    while (operation->top) {
      dep_condition_frame_t *top = operation->top;
      shell_condition_operation_t node_operation = top->node->operation;
      if (node_operation == SHELL_CONDITION_NOT) {
        operation->result.metadata =
            dep_condition_metadata_negate(operation->result.metadata);
        uint8_t status = operation->result.status;
        operation->result.status =
            ((status & DEP_STATUS_MAY_SUCCEED) ? DEP_STATUS_MAY_FAIL : 0) |
            ((status & DEP_STATUS_MAY_FAIL) ? DEP_STATUS_MAY_SUCCEED : 0);
      } else {
        bool conjunction = node_operation == SHELL_CONDITION_AND;
        uint8_t enter =
            conjunction ? DEP_STATUS_MAY_SUCCEED : DEP_STATUS_MAY_FAIL;
        uint8_t skip =
            conjunction ? DEP_STATUS_MAY_FAIL : DEP_STATUS_MAY_SUCCEED;
        if (top->step == DEP_CONDITION_LEFT) {
          top->left_status = operation->result.status;
          top->left_metadata = operation->result.metadata;
          top->left_covered = operation->result.covered;
          top->left_intrinsic = operation->result.intrinsic;
          operation->index = top->node->right;
          operation->active = top->active && (operation->result.status & enter);
          operation->guard = top->guard;
          top->step = DEP_CONDITION_RIGHT;
          if (operation->active &&
              operation->result.status == DEP_STATUS_EITHER) {
            uint16_t first = operation->first_primary[operation->index];
            operation->guard = dep_condition_guard(
                ctx,
                ctx->context->cmd + condition->nodes[first].primary.content,
                operation->guard);
            if (!operation->guard)
              return SHELL_DEP_ETRUNC;
            top->step = DEP_CONDITION_GUARDED_RIGHT;
          }
          descend = true;
          break;
        }
        operation->result.covered =
            top->left_covered &&
            (!(top->left_status & enter) || operation->result.covered);
        operation->result.intrinsic =
            top->left_intrinsic &&
            (!(top->left_status & enter) || operation->result.intrinsic);
        operation->result.metadata = dep_condition_metadata_join(
            top->left_metadata, operation->result.metadata, top->left_status,
            operation->result.status, enter);
        operation->result.status =
            (top->left_status & skip) |
            ((top->left_status & enter) ? operation->result.status : 0);
        if (top->step == DEP_CONDITION_GUARDED_RIGHT) {
          error = dep_publish_substitution_completion(
              ctx->graph, ctx->streams, ctx->context, ctx->owner, UINT32_MAX,
              operation->result.end, DEP_SNAPSHOT_BODY_WORD, false,
              DEP_EXPANSION_INCOMING, NULL, top->guard);
          if (error != SHELL_DEP_OK)
            return error;
        }
      }
      operation->status[top->index] = operation->result.status;
      shell_source_stack_mark_t mark = top->mark;
      operation->top = top->parent;
      shell_source_stack_rewind(mark);
    }
    if (descend)
      continue;
    if (!operation->top)
      break;
  }
  *result = operation->result;
  return SHELL_DEP_OK;
}

static SHELL_NONNULL(1) void dep_condition_publish_observations(
    const dep_condition_operation_t *op) {
  const shell_conditional_t *condition = op->context.condition;
  const uint8_t status[2] = {DEP_STATUS_MAY_SUCCEED, DEP_STATUS_MAY_FAIL};
  uint8_t lanes[2][SHELL_CONDITIONAL_MAX_NODES] = {{0}};
  for (unsigned lane = 0; lane < 2; ++lane)
    lanes[lane][condition->root] = op->result.status & status[lane];
  /* Postorder node IDs put parents before children in this reverse pass.
   * Each occurrence has one parent, so no worklist or persistent AST. */
  for (uint16_t i = condition->count; i-- > 0;) {
    const shell_condition_node_t *node = &condition->nodes[i];
    for (unsigned lane = 0; lane < 2; ++lane) {
      uint8_t allowed = lanes[lane][i];
      if (node->operation == SHELL_CONDITION_NOT) {
        lanes[lane][node->left] =
            shell_status_invert(allowed & DEP_STATUS_EITHER) |
            (allowed & SHELL_METADATA_ABSENT);
      } else if (node->operation != SHELL_CONDITION_PRIMARY) {
        uint8_t enter = node->operation == SHELL_CONDITION_AND
                            ? DEP_STATUS_MAY_SUCCEED
                            : DEP_STATUS_MAY_FAIL;
        shell_metadata_child_lanes(
            allowed, enter, op->status[node->left], op->status[node->right],
            false, &lanes[lane][node->left], &lanes[lane][node->right]);
      } else if (op->file_edge[i] &&
                 (allowed == status[0] || allowed == status[1])) {
        bool truth = (allowed == status[0]) != node->primary.negated;
        uint32_t bit = SHELL_DEP_EDGE_FLAG_METADATA_TRUE_ON_SUCCESS;
        bit <<= 2u * lane + !truth;
        op->context.graph->edges[op->file_edge[i] - 1u].flags |= bit;
      }
    }
  }
}

/* The source walker already accounted for short-circuit and coverage.
 * All consumers of the public certificate use this same result. */
static SHELL_NONNULL(1) void dep_condition_publish_flow(
    const dep_condition_operation_t *operation) {
  const dep_condition_context_t *ctx = &operation->context;
  shell_dep_cmd_t *cmd = &ctx->graph->nodes[ctx->owner].cmd;
  if (operation->result.intrinsic) {
    uint8_t status = operation->result.status;
    if (status == DEP_STATUS_MAY_SUCCEED || status == DEP_STATUS_MAY_FAIL)
      cmd->conditional_truth = status == DEP_STATUS_MAY_SUCCEED
                                   ? SHELL_CONDITIONAL_TRUE
                                   : SHELL_CONDITIONAL_FALSE;
  }
  cmd->conditional_status_covered =
      !ctx->depth && !cmd->conditional_operand_count && !cmd->backgrounded &&
      operation->result.covered;
  if (cmd->conditional_status_covered) {
    cmd->status_file_test_polarity =
        dep_condition_metadata_certificate(operation->result.metadata);
    /* A whole-owner certificate already represents these outcomes in the
     * simpler domain. Publish per-occurrence facts only where that domain
     * has no witness. */
    if (!cmd->status_file_test_polarity && operation->result.metadata.observed)
      dep_condition_publish_observations(operation);
  }
}

static SHELL_NONNULL(1) void dep_condition_operation_end(
    dep_condition_operation_t *operation) {
  if (operation->primary.expansion_pending)
    dep_expansion_walk_end(&operation->primary.expansion.walk,
                           operation->context.context);
  shell_source_stack_rewind(operation->base);
}
