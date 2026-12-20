/* Private shell_depgraph.c implementation; included at its dependency point. */

/* Presence is a scalar fact. Epochs let opaque writes invalidate all names
 * without traversing the observation inventory; subsequent writes override
 * that epoch locally. Parent maps are borrowed lazily at recursive entry. */
static SHELL_NONNULL(2) unsigned dep_presence_root(
    uint32_t root, const dep_route_journal_t *journal, dep_fd_ref_t name) {
  uint32_t epoch = dep_route_root_snapshot(root, journal, dep_fd_numeric(0),
                                           DEP_FD_ACCESS_VARIABLE_PRESENCE);
  uint32_t generation =
      epoch ? journal->arena->snapshots[epoch - 1].routes[0].value : 0;
  uint32_t entry = dep_route_root_snapshot(root, journal, name,
                                           DEP_FD_ACCESS_VARIABLE_PRESENCE);
  if (entry) {
    dep_fd_route_t fact = journal->arena->snapshots[entry - 1].routes[0];
    if (fact.value == generation ||
        (fact.kind == DEP_ROUTE_DYNAMIC && fact.value == UINT32_MAX))
      return fact.kind == DEP_ROUTE_INHERITED     ? SHELL_TEST_TRUE
             : fact.kind == DEP_ROUTE_UNAVAILABLE ? SHELL_TEST_FALSE
                                                  : 3u;
  }
  if (epoch)
    return 3u;
  uint8_t variable = shell_builtin_name_index(name.name, name.name_len);
  if (variable) {
    const char *spelling = shell_builtin_variable_index_name(variable);
    if (!strcmp(spelling, "LC_ALL") || !strcmp(spelling, "UID") ||
        !strcmp(spelling, "EUID") || !strcmp(spelling, "PPID") ||
        !strcmp(spelling, "SHELLOPTS") || !strcmp(spelling, "BASHOPTS") ||
        !strcmp(spelling, "BASH_VERSINFO"))
      return SHELL_TEST_TRUE;
    if (shell_builtin_variable_index_properties(variable) &
        SHELL_VARIABLE_FROZEN)
      return SHELL_TEST_FALSE;
  }
  return 3u;
}

static SHELL_NONNULL(1,
                     3) int dep_presence_writer_compare(const void *context,
                                                        uint32_t index,
                                                        const void *pending) {
  DEP_METADATA_WORK(SHELLSPLIT_TEST_WORK_OBSERVATION_INDEX);
  const dep_route_journal_t *journal = context;
  const dep_presence_writer_t *a = &journal->arena->presence_writers[index],
                              *b = pending;
  if (a->operation != b->operation)
    return (uintptr_t)a->operation < (uintptr_t)b->operation ? -1 : 1;
  return dep_fd_ref_compare(a->name, b->name);
}

static SHELL_NONNULL(1, 3) uint32_t
    dep_presence_writer(dep_route_journal_t *journal, dep_fd_ref_t name,
                        const char *operation) {
  dep_presence_writer_t key = {.operation = operation, .name = name};
  uint32_t candidate = journal->arena->presence_writer_count + 1;
  uint32_t match = dep_avl_intern(journal->arena->presence_writer_index,
                                  &journal->arena->presence_writer_root,
                                  candidate, DEP_PRESENCE_WRITER_CAPACITY,
                                  dep_presence_writer_compare, journal, &key);
  if (match == candidate) {
    DEP_METADATA_EVENT(SHELLSPLIT_TEST_WORK_OBSERVATION_INDEX);
    journal->arena->presence_writers[journal->arena->presence_writer_count++] =
        key;
  }
  return match;
}

/* Store name's presence in every version. name's spelling must outlive the
 * facts (they are keyed by its interned spelling). */
static SHELL_NONNULL(1, 2) bool dep_presence_put(dep_route_state_t *state,
                                                 dep_route_journal_t *journal,
                                                 dep_fd_ref_t name,
                                                 unsigned presence,
                                                 const char *operation) {
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  uint32_t stamp =
      operation ? dep_presence_writer(journal, name, operation) : 0;
  if (operation && !stamp)
    return false;
  dep_route_state_t result = {0};
  dep_route_iterator_t iterator = dep_route_iterator(state);
  uint32_t root;
  bool ready = false;
  while (dep_route_next(&iterator, journal, &root)) {
    dep_route_state_t one = dep_route_state_single(root);
    uint32_t epoch = dep_route_root_snapshot(root, journal, dep_fd_numeric(0),
                                             DEP_FD_ACCESS_VARIABLE_PRESENCE);
    uint32_t generation =
        epoch ? journal->arena->snapshots[epoch - 1].routes[0].value : 0;
    uint32_t old = dep_route_root_snapshot(root, journal, name,
                                           DEP_FD_ACCESS_VARIABLE_PRESENCE);
    const dep_route_set_t *previous =
        old ? &journal->arena->snapshots[old - 1] : NULL;
    uint32_t identity = stamp;
    if (!operation && previous && previous->count > 1 &&
        (previous->routes[0].value == generation ||
         (previous->routes[0].kind == DEP_ROUTE_DYNAMIC &&
          previous->routes[0].value == UINT32_MAX)))
      identity = previous->routes[1].value;
    dep_route_set_t fact = {.count = 2};
    fact.routes[0] =
        (dep_fd_route_t){presence == SHELL_TEST_TRUE    ? DEP_ROUTE_INHERITED
                         : presence == SHELL_TEST_FALSE ? DEP_ROUTE_UNAVAILABLE
                                                        : DEP_ROUTE_DYNAMIC,
                         generation};
    fact.routes[1] = (dep_fd_route_t){DEP_ROUTE_INHERITED, identity};
    if (!dep_route_state_append_one(&one, journal, name,
                                    DEP_FD_ACCESS_VARIABLE_PRESENCE, fact))
      return false;
    if (!ready)
      result = one;
    else if (!dep_route_state_add_root(&result, journal, one.root))
      return false;
    ready = true;
  }
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  result.truncated |= state->truncated;
  *state = result;
  return true;
}

/* Presence of an observed name; a parse that observes no presence stores
 * none. */
static SHELL_NONNULL(1, 2) bool dep_presence_store_kind(
    dep_route_state_t *state, dep_route_journal_t *journal, dep_fd_ref_t name,
    unsigned presence, const char *operation) {
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  if (!journal->read_observations.presence)
    return true;
  /* Root-inventory names outlive recursive program scratch and its views. */
  const dep_read_observation_t *observed =
      dep_read_observation_find(&journal->read_observations, name);
  if (!observed || shell_source_resource_error() != SHELL_OK)
    return false;
  return dep_presence_put(state, journal, observed->fd, presence, operation);
}

static SHELL_NONNULL(1, 2, 5) bool dep_presence_store(
    dep_route_state_t *state, dep_route_journal_t *journal, dep_fd_ref_t name,
    unsigned presence, const char *operation) {
  return dep_presence_store_kind(state, journal, name, presence, operation);
}

/* Observe only an unchanged inherited scalar. Equal-valued writes carry a
 * distinct identity, so a child's assignment cannot constrain its parent.
 * The name must be in the read-observation inventory. A `test`/`[` -v operand
 * qualifies because admission refuses every lookup whose operator or operand
 * a resolver could still supply, so each name reaching here was observed
 * during the scan; nothing here rechecks that. */
typedef struct dep_presence_frame {
  struct dep_presence_frame *next;
  shell_source_stack_mark_t mark;
  dep_route_state_t state;
  dep_route_set_t origin;
  dep_fd_ref_t event;
} dep_presence_frame_t;

static SHELL_NONNULL(1, 2, 5) bool dep_presence_assume(
    dep_route_state_t *state, dep_route_journal_t *journal, dep_fd_ref_t name,
    unsigned presence, bool *possible) {
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  const dep_read_observation_t *observed =
      dep_read_observation_find(&journal->read_observations, name);
  if (!observed || shell_source_resource_error() != SHELL_OK)
    return false;
  name = observed->fd;
  shell_source_stack_mark_t root_mark = shell_source_stack_mark();
  dep_presence_frame_t *frames = NULL;
  dep_route_state_t current = *state;
  for (;;) {
    bool feasible =
        (dep_presence_root(current.root, journal, name) & presence) != 0;
    if (shell_source_resource_error() != SHELL_OK)
      goto failed;
    if (!feasible) {
      *possible = false;
      shell_source_stack_rewind(root_mark);
      return true;
    }
    dep_route_state_t before = current;
    if (!dep_presence_store_kind(&current, journal, name, presence, NULL))
      goto failed;
    dep_route_set_t scope =
        dep_fd_raw_fact(&before, journal, dep_fd_numeric(SHELL_DEP_FD_NONE),
                        DEP_FD_ACCESS_PRIVATE_SCOPE);
    if (shell_source_resource_error() != SHELL_OK)
      goto failed;
    if (!scope.count)
      break;
    uint32_t entry = dep_route_root_snapshot(before.root, journal, name,
                                             DEP_FD_ACCESS_VARIABLE_PRESENCE);
    uint32_t epoch =
        dep_route_root_snapshot(before.root, journal, dep_fd_numeric(0),
                                DEP_FD_ACCESS_VARIABLE_PRESENCE);
    if (shell_source_resource_error() != SHELL_OK)
      goto failed;
    if (scope.routes[0].value == UINT32_MAX) {
      /* Earlier assignment RHS commits are installed at entry with their own
       * writer identity (dep_child_prior_assignments), so they are not an
       * observation of the unchanged inherited binding. */
      const dep_route_set_t *fact =
          entry ? &journal->arena->snapshots[entry - 1] : NULL;
      if (!epoch && (!fact || fact->count < 2 || !fact->routes[1].value)) {
        dep_route_set_t observation = {0};
        dep_route_set_set(&observation,
                          (dep_fd_route_t){DEP_ROUTE_INHERITED, presence});
        if (!dep_observation_remember(&current, journal, name,
                                      DEP_FD_ACCESS_VARIABLE_PRESENCE,
                                      observation))
          goto failed;
      }
      break;
    }
    dep_fd_ref_t event = dep_fd_numeric(scope.routes[0].value - 1);
    dep_route_set_t origin =
        dep_fd_raw_fact(&before, journal, event, DEP_FD_ACCESS_PRIVATE_ENTRY);
    dep_route_state_t parent = dep_route_state_single(origin.routes[0].value);
    uint32_t parent_entry = dep_route_root_snapshot(
        parent.root, journal, name, DEP_FD_ACCESS_VARIABLE_PRESENCE);
    uint32_t parent_epoch =
        dep_route_root_snapshot(parent.root, journal, dep_fd_numeric(0),
                                DEP_FD_ACCESS_VARIABLE_PRESENCE);
    if (shell_source_resource_error() != SHELL_OK)
      goto failed;
    if ((entry ? entry : 0) != (parent_entry ? parent_entry : 0) ||
        (epoch ? epoch : 0) != (parent_epoch ? parent_epoch : 0))
      break;
    shell_source_stack_mark_t mark = shell_source_stack_mark();
    dep_presence_frame_t *frame =
        shell_source_stack_push(sizeof(*frame), _Alignof(dep_presence_frame_t));
    if (!frame)
      goto failed;
    *frame = (dep_presence_frame_t){frames, mark, current, origin, event};
    frames = frame;
    current = parent;
  }
  while (frames) {
    dep_presence_frame_t *frame = frames;
    frame->origin.routes[0].value = current.root;
    current = frame->state;
    if (!dep_route_state_store_access(&current, journal, frame->event,
                                      DEP_FD_ACCESS_PRIVATE_ENTRY,
                                      frame->origin))
      goto failed;
    shell_source_stack_mark_t mark = frame->mark;
    frames = frame->next;
    shell_source_stack_rewind(mark);
  }
  if (shell_source_resource_error() != SHELL_OK)
    goto failed;
  *state = current;
  *possible = true;
  shell_source_stack_rewind(root_mark);
  return true;

failed:
  shell_source_stack_rewind(root_mark);
  return false;
}

static SHELL_NONNULL(1, 2, 4) bool dep_presence_clear(
    dep_route_state_t *state, dep_route_journal_t *journal,
    const dep_prefix_assignment_set_t *restored, const char *operation,
    uint32_t entry) {
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  if (!journal->read_observations.presence)
    return true;
  uint32_t generation =
      dep_presence_writer(journal, dep_fd_numeric(0), operation);
  if (!generation)
    return false;
  dep_route_state_t result = {0};
  dep_route_iterator_t iterator = dep_route_iterator(state);
  uint32_t root;
  bool ready = false;
  dep_route_state_t installed = dep_route_state_single(entry);
  while (dep_route_next(&iterator, journal, &root)) {
    dep_route_state_t one = dep_route_state_single(root);
    dep_route_set_t epoch = {0};
    dep_route_set_set(&epoch, (dep_fd_route_t){DEP_ROUTE_DYNAMIC, generation});
    if (!dep_route_state_append_one(&one, journal, dep_fd_numeric(0),
                                    DEP_FD_ACCESS_VARIABLE_PRESENCE, epoch))
      return false;
    for (uint32_t i = 0; restored && i < restored->count; ++i) {
      dep_token_t prefix = {restored->names[i].start, restored->names[i].len};
      if (dep_prefix_assignment_visible(restored, &prefix, &installed,
                                        journal) != SHELL_TEST_TRUE)
        continue;
      dep_fd_ref_t name = {.name = restored->names[i].start,
                           .name_len = restored->names[i].len,
                           .value = SHELL_DEP_FD_NAMED};
      if (!(dep_read_observation(&journal->read_observations, name) &
            DEP_READ_OBSERVE_PRESENCE))
        continue;
      if (!dep_presence_store_kind(&one, journal, name,
                                   dep_presence_root(root, journal, name),
                                   NULL))
        return false;
    }
    if (!ready)
      result = one;
    else if (!dep_route_state_add_root(&result, journal, one.root))
      return false;
    ready = true;
  }
  if (shell_source_resource_error() != SHELL_OK)
    return false;
  result.truncated |= state->truncated;
  *state = result;
  return true;
}
