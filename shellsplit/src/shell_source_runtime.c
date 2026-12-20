#include "alloc.h"
#include "shell_bits_internal.h"
#include "shell_heredoc_storage_internal.h"
#include "shell_source.h"
#include "shell_source_lexical_internal.h"
#include "shell_source_runtime_internal.h"
#include <limits.h>
#include <stdlib.h>
#include <string.h>

/* Internal views share one immutable source operation. User callbacks suspend
 * its scalar state and keep its cache live in the owning workspace. */
#define SHELL_SOURCE_INDEX_PROBES (4u * SHELL_MAX_SUBCOMMANDS)
typedef shell_source_index_entry_t source_index_entry_t;
static _Thread_local shell_source_operation_t source_operation;
static _Thread_local shell_source_local_storage_t default_local_storage;

static shell_source_local_storage_t *source_local_storage(void) {
  return source_operation.local ? source_operation.local
                                : &default_local_storage;
}

static shell_source_array_boundary_t *source_inline_arrays(void) {
  return source_operation.inline_arrays ? source_operation.inline_arrays
                                        : source_local_storage()->arrays;
}
static _Thread_local shell_source_index_t default_index;
static _Thread_local unsigned default_generation;
static _Thread_local bool default_index_borrowed;
/* Heap blocks come in pages of this size. A frame larger than a page gets a
 * block rounded up to whole pages: the frame alone would leave a block
 * exactly full, and every small frame pushed after it would then need a
 * block of its own. */
#define SHELL_SOURCE_STACK_PAGE 4096u

struct shell_source_stack_block {
  shell_source_stack_block_t *next;
  size_t capacity;
  _Alignas(max_align_t) unsigned char data[];
};

/* The capacity of the block a frame or record of this size needs, or zero
 * when the block header would not fit beside it. */
static size_t source_block_capacity(size_t size) {
  size_t capacity = SHELL_SOURCE_STACK_PAGE;
  if (size > SHELL_SOURCE_STACK_PAGE) {
    capacity = size + (SHELL_SOURCE_STACK_PAGE - 1);
    if (capacity < size)
      return 0;
    capacity &= ~(size_t)(SHELL_SOURCE_STACK_PAGE - 1);
  }
  return capacity <= SIZE_MAX - sizeof(shell_source_stack_block_t) ? capacity
                                                                   : 0;
}

/* Release only a detached chain of dead traversal blocks. The allocator
 * need not see the operation's TLS pointer updated for every block. */
static void source_blocks_release(shell_source_stack_block_t *block) {
  while (block) {
    shell_source_stack_block_t *next = block->next;
    free(block);
    block = next;
  }
}

static void source_stack_release_empty(void) {
  if (source_operation.depth || source_operation.stack_top.block ||
      source_operation.stack_top.used)
    return;
  shell_source_stack_block_t *blocks = source_operation.stack_blocks;
  source_operation.stack_blocks = NULL;
  source_blocks_release(blocks);
}

/* Shared source arena bound. Printer pieces, live nested delimiter values,
 * decoded subjects, conditional patterns, compiled conditional programs and
 * compiled builtin-test programs use the front. Persistent subscript facts and
 * iterator continuation records use the tail. The value allowance covers
 * pattern units, a literal run's size_t prefix table, a decoded subject,
 * conditional program nodes, prepared test arguments/nodes and one bounded
 * ambiguous-grammar chart with alignment.
 * These programs borrow this arena through nested analysis; chart storage
 * is released on return.
 * This bounds storage independently of syntax/depth/output capacities and
 * does not inspect source bytes. */
bool shell_source_workspace_size(size_t length, size_t *size) {
  const size_t factor = SHELL_HEREDOC_PIECE_FACTOR +
                        SHELL_HEREDOC_PENDING_FACTOR +
                        SHELL_SOURCE_VALUE_SCRATCH_FACTOR +
                        sizeof(shell_source_array_boundary_t) + 64;
  *size = 0;
  if (length > SIZE_MAX / factor)
    return false;
  *size = length * factor;
  return true;
}

static _Thread_local shell_source_work_t source_work;

void shell_source_work_begin(size_t length) {
  if (source_work.depth++ != 0)
    return;
  size_t levels = 1;
  if (length)
    levels =
        sizeof(uint64_t) * CHAR_BIT - (size_t)shell_clz64((uint64_t)length);
  size_t factor = 1024 * levels;
  source_work.remaining =
      length >= SIZE_MAX / factor ? SIZE_MAX : (length + 1) * factor;
  source_work.exhausted = false;
}

void shell_source_work_end(void) { source_work.depth--; }

bool shell_source_work_charge(size_t units) {
  if (!source_work.depth)
    return true;
  if (units > source_work.remaining) {
    source_work.remaining = 0;
    source_work.exhausted = true;
  } else
    source_work.remaining -= units;
  return !source_work.exhausted;
}

bool shell_source_work_exhausted(void) {
  return source_work.depth && source_work.exhausted;
}

size_t shell_source_work_probe_limit(size_t length) {
  if (!source_work.depth)
    return length;
  if (source_work.exhausted)
    return 0;
  /* remaining + 1 cannot overflow in this branch. */
  return length > source_work.remaining ? source_work.remaining + 1 : length;
}

void shell_source_work_fail(void) {
  if (source_work.depth) {
    source_work.remaining = 0;
    source_work.exhausted = true;
  }
}

void shell_source_work_limit(size_t units) {
  if (units < source_work.remaining)
    source_work.remaining = units;
}

static SHELL_NONNULL(1) void source_operation_begin(const char *input,
                                                    size_t length,
                                                    unsigned char *storage,
                                                    size_t storage_size);
static SHELL_NONNULL(1) shell_error_t
    source_operation_begin_owned(const char *input, size_t length,
                                 unsigned char *storage, size_t storage_size);

bool shell_source_operation_active(void) { return source_operation.depth != 0; }

void shell_source_operation_begin(const char *input, size_t length) {
  source_operation_begin(input, length, NULL, 0);
}

void shell_source_operation_begin_with(const char *input, size_t length,
                                       max_align_t *storage,
                                       size_t storage_words) {
  /* One word is the placeholder a nested entry declares. */
  source_operation_begin(input, length, (unsigned char *)storage,
                         storage_words > 1 ? storage_words * sizeof(*storage)
                                           : 0);
}

/* storage is NULL for an operation without frame storage. */
static SHELL_NONNULL(1) void source_operation_begin(const char *input,
                                                    size_t length,
                                                    unsigned char *storage,
                                                    size_t storage_size) {
  shell_source_work_begin(length);
  if (source_operation.depth++ != 0)
    return;
  source_operation.inline_storage = storage;
  source_operation.inline_capacity = storage_size;
  source_operation.inline_live = 0;
  source_operation.record_end = storage_size;
  source_operation.record_blocks = NULL;
  source_operation.record_block = NULL;
  source_operation.record_used = 0;
  source_operation.record_walks = 0;
  source_operation.begin = (uintptr_t)input;
  source_operation.end = (uintptr_t)input + length;
  source_operation.scope = (shell_source_scope_t){
      source_operation.begin, source_operation.end, source_operation.begin};
  source_operation.bytes_prechecked = false;
  source_operation.index = NULL;
  source_operation.owns_default_index = !default_index_borrowed;
  if (source_operation.owns_default_index) {
    default_index_borrowed = true;
    source_operation.index = &default_index;
    if (++default_generation == 0) {
      memset(&default_index, 0, sizeof(default_index));
      default_generation = 1;
    }
    source_operation.generation = default_generation;
  }
  source_operation.workspace = NULL;
  source_operation.workspace_begin = source_operation.begin;
  source_operation.workspace_end = source_operation.end;
  source_operation.workspace_size = source_operation.scratch_used = 0;
  source_operation.private_reserved = 0;
  source_operation.scratch_exhausted = false;
  source_operation.structural_exhausted = false;
  source_operation.allocation_failed = false;
  source_operation.owned_workspace = NULL;
  source_operation.arrays = (shell_source_array_index_t){0};
  source_operation.inline_arrays = NULL;
}

void shell_source_operation_prechecked(void) {
  source_operation.bytes_prechecked = true;
}

bool shell_source_operation_begin_owned(const char *input, size_t length) {
  return source_operation_begin_owned(input, length, NULL, 0) == SHELL_OK;
}

shell_error_t shell_source_operation_begin_owned_with(const char *input,
                                                      size_t length,
                                                      max_align_t *storage,
                                                      size_t storage_words) {
  return source_operation_begin_owned(
      input, length, (unsigned char *)storage,
      storage_words > 1 ? storage_words * sizeof(*storage) : 0);
}

/* The sizing scan and the workspace reservation above the private scratch
 * belong to the outermost operation. storage is NULL without frame storage. */
static SHELL_NONNULL(1) shell_error_t
    source_operation_begin_owned(const char *input, size_t length,
                                 unsigned char *storage, size_t storage_size) {
  source_operation_begin(input, length, storage, storage_size);
  shell_error_t resource = shell_source_resource_error();
  if (resource != SHELL_OK) {
    shell_source_operation_end();
    return resource;
  }
  if (source_operation.depth != 1)
    return SHELL_OK;
  /* One conservative sizing scan, not another syntax pass. Conditional words
   * need the source-sized value allowance alongside persistent bracket facts.
   * Flat documents otherwise retain their two-byte delimiter bound. Spilling
   * the bracket index must preserve the ordinary temporary scratch capacity.
   * Raw quoted/data markers may overreserve without changing admission. */
  bool document = false, grouped = false, conditional = false;
  size_t brackets = 0, checked_end = 0;
  for (size_t i = 0; i < length; i++) {
    /* Only these four bytes can affect sizing. Inspect one bounded word
     * per chunk, but retain the same byte-based charge. */
    if (i >= checked_end && length - i >= sizeof(uint64_t) &&
        shell_source_work_probe_limit(sizeof(uint64_t)) == sizeof(uint64_t)) {
      uint64_t word;
      memcpy(&word, input + i, sizeof(word));
      checked_end = i + sizeof(word);
      const uint64_t ones = UINT64_C(0x0101010101010101);
      const uint64_t highs = UINT64_C(0x8080808080808080);
      uint64_t bracket = word ^ (ones * (unsigned char)'[');
      uint64_t left = word ^ (ones * (unsigned char)'<');
      uint64_t right = word ^ (ones * (unsigned char)'>');
      uint64_t dollar = word ^ (ones * (unsigned char)'$');
      if (!((((bracket - ones) & ~bracket) | ((left - ones) & ~left) |
             ((right - ones) & ~right) | ((dollar - ones) & ~dollar)) &
            highs)) {
        if (!shell_source_word_scan_ok(sizeof(word)))
          goto work_exhausted;
        i = checked_end - 1;
        continue;
      }
    }
    if (!shell_source_word_scan_ok(1))
      goto work_exhausted;
    char byte = input[i];
    brackets += byte == '[';
    /* Later markers cannot change the chosen workspace size. */
    if (conditional || (document && grouped))
      continue;
    /* The sizing predicates use the same continued successor. */
    if ((byte == '[' && !conditional) ||
        (byte == '<' && (!document || !grouped)) ||
        ((byte == '>' || byte == '$') && !grouped)) {
      size_t next = shell_source_logical_following(input, length, i);
      if (next < length) {
        char following = input[next];
        if (byte == '[')
          conditional |= following == '[';
        else if (byte == '<')
          document |= following == '<';
        if (!grouped)
          grouped = ((byte == '<' || byte == '>') && following == '(') ||
                    (byte == '$' && (following == '{' || following == '(' ||
                                     following == '['));
      }
    }
  }
  if (shell_source_work_exhausted())
    goto work_exhausted;
  source_operation.arrays.count = brackets;
  bool array_storage = brackets > SHELL_SOURCE_INLINE_ARRAYS;
  if (!document && !array_storage && !conditional)
    return SHELL_OK;
  size_t size = 0;
  bool source_sized = conditional || (document && grouped);
  bool sized = true;
  if (source_sized)
    sized = shell_source_workspace_size(length, &size);
  else {
    size = SHELL_SOURCE_INLINE_SCRATCH;
    if (document) {
      sized = length <= (SIZE_MAX - size) / 2;
      if (sized)
        size += 2 * length;
    }
    size_t padding = _Alignof(shell_source_array_boundary_t) - 1;
    if (brackets) {
      sized = sized && size <= SIZE_MAX - padding &&
              brackets <= (SIZE_MAX - size - padding) /
                              sizeof(shell_source_array_boundary_t);
      if (sized)
        size += brackets * sizeof(shell_source_array_boundary_t) + padding;
    }
  }
  if (!sized) {
    /* The reservation size is not representable; no allocation was tried. */
    shell_source_operation_end();
    return SHELL_ETRUNC;
  }
  /* A document, a conditional or array storage each size the workspace above
   * the private scratch, so the owned allocation is always needed. */
  source_operation.owned_workspace = malloc(size);
  if (!source_operation.owned_workspace) {
    shell_source_operation_end();
    return SHELL_ENOMEM;
  }
  source_operation.workspace = source_operation.owned_workspace;
  source_operation.workspace_size = size;
  return SHELL_OK;
work_exhausted:
  /* The sizing census has not completed. Never allocate using it, and
   * leave an enclosing composite work scope active with its failure intact. */
  shell_source_operation_end();
  return SHELL_ETRUNC;
}

void shell_source_operation_end(void) {
  shell_source_work_end();
  if (--source_operation.depth == 0) {
    free(source_operation.owned_workspace);
    source_operation.owned_workspace = NULL;
    /* A lexical scope can end inside a traversal. Its frames belong to
     * the code that pushed them, including when a subscript opened the scope.
     * Its frame storage is no longer referenced. */
    source_stack_release_empty();
    source_operation.inline_storage = NULL;
    source_operation.inline_capacity = 0;
    source_operation.inline_live = 0;
    /* The frame buffer ends with the operation, and so do its records. */
    source_operation.record_end = 0;
    shell_source_stack_block_t *blocks = source_operation.record_blocks;
    source_operation.record_blocks = NULL;
    source_operation.record_block = NULL;
    source_blocks_release(blocks);
    source_operation.record_used = 0;
    source_operation.record_walks = 0;
    source_operation.free_metadata_tasks = NULL;
    if (source_operation.owns_default_index)
      default_index_borrowed = false;
    source_operation.owns_default_index = false;
    source_operation.index = NULL;
    source_operation.workspace = NULL;
    source_operation.workspace_size = source_operation.scratch_used = 0;
    source_operation.private_reserved = 0;
    source_operation.inline_arrays = NULL;
    /* Resource failures belong to the operation that has just ended. Leaf
     * graph readers also decode retained words outside a source operation. */
    source_operation.scratch_exhausted = false;
    source_operation.allocation_failed = false;
  }
}

void shell_source_operation_suspend(shell_source_suspension_t *suspension) {
  suspension->previous = source_operation;
  suspension->previous.suspended_work = source_work;
  source_work = (shell_source_work_t){0};
  source_operation = (shell_source_operation_t){.local = &suspension->local};
  /* The suspended operation keeps its local backing at the original address.
   * Only the evictable default index is lent to the isolated operation. */
  if (suspension->previous.owns_default_index)
    default_index_borrowed = false;
}

void shell_source_operation_restore(
    const shell_source_suspension_t *suspension) {
  source_work = suspension->previous.suspended_work;
  source_operation = suspension->previous;
  if (source_operation.owns_default_index)
    default_index_borrowed = true;
}

void shell_source_operation_index(shell_source_index_t *index) {
  if (source_operation.depth != 1)
    return; /* An internal subparse already shares its owner's backing. */
  if (source_operation.owns_default_index)
    default_index_borrowed = false;
  source_operation.owns_default_index = false;
  /* A probe reads the payload only after its generation matches. */
  for (size_t slot = 0; slot < SHELL_SOURCE_INDEX_CAPACITY; ++slot)
    index->entries[slot].generation = 0;
  source_operation.index = index;
  source_operation.generation = 1;
}

static SHELL_NONNULL(1, 2) void source_workspace_begin(
    shell_source_workspace_scope_t *previous, const char *source, size_t length,
    void *buffer, size_t size, bool retained) {
  uintptr_t begin = (uintptr_t)source;
  *previous = (shell_source_workspace_scope_t){
      .buffer = source_operation.workspace,
      .size = source_operation.workspace_size,
      .used = source_operation.scratch_used,
      .private_reserved = source_operation.private_reserved,
      .exhausted = source_operation.scratch_exhausted,
      .inherit = begin >= source_operation.workspace_begin &&
                 begin <= source_operation.workspace_end &&
                 length <= source_operation.workspace_end - begin,
      .begin = source_operation.workspace_begin,
      .end = source_operation.workspace_end,
      .arrays = source_operation.arrays,
      .previous_inline_arrays = source_operation.inline_arrays};
  /* Source-domain inheritance and physical arena ownership are independent.
   * A foreign source may itself borrow bytes from the parent's scratch. */
  size_t private_used =
      previous->buffer ? previous->private_reserved : previous->used;
  if (!previous->inherit) {
    source_operation.scratch_exhausted = false;
    source_operation.workspace = NULL;
    source_operation.workspace_size = 0;
    source_operation.scratch_used = private_used;
    source_operation.workspace_begin = begin;
    source_operation.workspace_end = begin + length;
    source_operation.arrays = (shell_source_array_index_t){0};
  }
  bool replace = buffer && (retained || size > SHELL_SOURCE_INLINE_SCRATCH) &&
                 buffer != source_operation.workspace;
  previous->share_arrays = previous->inherit && !replace;
  if (!previous->share_arrays)
    source_operation.inline_arrays = previous->inline_arrays;
  if (replace) {
    source_operation.workspace = buffer;
    /* A foreign view may explicitly borrow the current external arena.
     * Its new index must stay below the parent's retained tail facts. */
    bool reuse = buffer == previous->buffer;
    source_operation.workspace_size = reuse ? previous->size : size;
    source_operation.scratch_used = reuse ? previous->used : 0;
    source_operation.arrays = (shell_source_array_index_t){0};
  }
  source_operation.private_reserved = private_used;
}

void shell_source_workspace_begin(shell_source_workspace_scope_t *previous,
                                  const char *source, size_t length,
                                  void *buffer, size_t size) {
  source_workspace_begin(previous, source, length, buffer, size, false);
}

void shell_source_workspace_begin_retained(
    shell_source_workspace_scope_t *previous, const char *source, size_t length,
    void *buffer, size_t size) {
  source_workspace_begin(previous, source, length, buffer, size, true);
}

static SHELL_NONNULL(1) void source_workspace_end(
    const shell_source_workspace_scope_t *previous, bool propagate_failure) {
  bool failed = source_operation.scratch_exhausted;
  source_operation.workspace = previous->buffer;
  if (!previous->share_arrays) {
    source_operation.workspace_size = previous->size;
    source_operation.arrays = previous->arrays;
  }
  source_operation.scratch_used = previous->used;
  source_operation.private_reserved = previous->private_reserved;
  source_operation.workspace_begin = previous->begin;
  source_operation.workspace_end = previous->end;
  source_operation.inline_arrays = previous->previous_inline_arrays;
  source_operation.scratch_exhausted =
      previous->exhausted || (propagate_failure && previous->inherit && failed);
}

void shell_source_workspace_end(
    const shell_source_workspace_scope_t *previous) {
  source_workspace_end(previous, true);
}

void shell_source_workspace_discard(
    const shell_source_workspace_scope_t *previous) {
  source_workspace_end(previous, false);
}

size_t shell_source_scratch_mark(void) { return source_operation.scratch_used; }

void *shell_source_scratch_take(size_t size) {
  if (shell_source_allocation_failed() || !shell_source_work_charge(1))
    return NULL;
  size_t capacity = source_operation.workspace ? source_operation.workspace_size
                                               : SHELL_SOURCE_INLINE_SCRATCH;
  if (size > capacity - source_operation.scratch_used) {
    source_operation.scratch_exhausted = true;
    return NULL;
  }
  unsigned char *base = source_operation.workspace
                            ? source_operation.workspace
                            : source_local_storage()->scratch;
  void *result = base + source_operation.scratch_used;
  source_operation.scratch_used += size;
  return result;
}

void *shell_source_scratch_take_array(size_t count, size_t element_size,
                                      size_t alignment) {
  /* Reserve the actual alignment gap, not its worst case. A caller-owned
   * arena can have exactly enough room for an already-aligned array. */
  unsigned char *base = source_operation.workspace
                            ? source_operation.workspace
                            : source_local_storage()->scratch;
  size_t padding =
      (-(uintptr_t)(base + source_operation.scratch_used)) & (alignment - 1);
  if (count > (SIZE_MAX - padding) / element_size) {
    source_operation.scratch_exhausted = true;
    return NULL;
  }
  unsigned char *storage =
      shell_source_scratch_take(count * element_size + padding);
  return storage ? storage + padding : NULL;
}

void shell_source_scratch_release(size_t mark) {
  source_operation.scratch_used = mark;
}

bool shell_source_scratch_exhausted(void) {
  return source_operation.scratch_exhausted ||
         source_operation.allocation_failed ||
         (source_operation.depth && !source_operation.index);
}

bool shell_source_allocation_failed(void) {
  return source_operation.depth && source_operation.allocation_failed;
}

shell_error_t shell_source_resource_error(void) {
  if (shell_source_allocation_failed())
    return SHELL_ENOMEM;
  if (shell_source_work_exhausted() || shell_source_scratch_exhausted() ||
      shell_source_structural_exhausted())
    return SHELL_ETRUNC;
  return SHELL_OK;
}

shell_source_stack_mark_t shell_source_stack_mark(void) {
  return source_operation.stack_top;
}

void *shell_source_stack_push(size_t size, size_t alignment) {
  if (shell_source_allocation_failed() || shell_source_work_exhausted())
    return NULL;
  shell_source_stack_mark_t *top = &source_operation.stack_top;
  shell_source_stack_block_t *block = top->block;
  size_t used = top->used, padding = -used & (alignment - 1);
  /* In the frame buffer a frame stops short of the records at its end. */
  size_t capacity = block ? block->capacity : source_operation.record_end;
  if (capacity && padding <= capacity - used &&
      size <= capacity - used - padding) {
    top->used += padding + size;
    return block ? block->data + used + padding
                 : source_operation.inline_storage + used + padding;
  }
  shell_source_stack_block_t **next =
      block ? &block->next : &source_operation.stack_blocks;
  if (!*next || size > (*next)->capacity) {
    /* A large frame gets its own block. Do not propagate its size to the
     * next block: consecutive large frames would double the reservation at
     * each level even when the requested frame size stays constant. */
    size_t capacity = source_block_capacity(size);
    if (!capacity) {
      /* No allocation was attempted: the requested page-rounded block
       * cannot be represented, which is a capacity refusal, not ENOMEM. */
      shell_source_structural_fail();
      return NULL;
    }
    shell_source_stack_block_t *grown;
    if (*next) {
      grown = realloc(*next, sizeof(*grown) + capacity);
      if (!grown)
        goto exhausted;
    } else {
      grown = malloc(sizeof(*grown) + capacity);
      if (!grown)
        goto exhausted;
      grown->next = NULL;
    }
    grown->capacity = capacity;
    *next = grown;
  }
  /* The frames continue in a block: the frame buffer stays live up to here,
   * and a record must stay above that. */
  if (!block)
    source_operation.inline_live = used;
  *top = (shell_source_stack_mark_t){*next, size};
  return (*next)->data;
exhausted:
  source_operation.allocation_failed = true;
  source_operation.scratch_exhausted = true;
  return NULL;
}

void shell_source_stack_rewind(shell_source_stack_mark_t mark) {
  source_operation.stack_top = mark;
  if (!mark.block)
    source_operation.inline_live = mark.used;
  source_stack_release_empty();
}

shell_source_record_mark_t shell_source_record_mark(void) {
  return (shell_source_record_mark_t){source_operation.record_end,
                                      source_operation.record_block,
                                      source_operation.record_used};
}

shell_source_record_mark_t shell_source_record_walk(void) {
  source_operation.record_walks++;
  return shell_source_record_mark();
}

struct word_region_metadata_task **shell_source_metadata_free_list(void) {
  return &source_operation.free_metadata_tasks;
}

void *shell_source_record_push(size_t size, size_t alignment) {
  /* Deferred syntax validation can record a later work refusal while
   * retaining the error-ordering of already queued children. */
  if (shell_source_allocation_failed())
    return NULL;
  /* Above the frames, down from the end of the frame buffer. An operation
   * without one is past that already. */
  size_t end = source_operation.record_end;
  size_t live = source_operation.stack_top.block
                    ? source_operation.inline_live
                    : source_operation.stack_top.used;
  if (end && end >= size) {
    size_t begin = (end - size) & ~(alignment - 1);
    if (begin >= live) {
      source_operation.record_end = begin;
      return source_operation.inline_storage + begin;
    }
  }
  /* Past the frames' reach, in blocks of their own. */
  shell_source_stack_block_t *block = source_operation.record_block;
  size_t used = source_operation.record_used,
         padding = block ? -used & (alignment - 1) : 0;
  if (block && padding <= block->capacity - used &&
      size <= block->capacity - used - padding) {
    source_operation.record_used = used + padding + size;
    return block->data + used + padding;
  }
  /* Blocks after the current one are what earlier walks left; the operation
   * keeps them for the next. */
  shell_source_stack_block_t **link =
      block ? &block->next : &source_operation.record_blocks;
  /* Both successors are outside the live record prefix. */
  if (*link && size > (*link)->capacity && (*link)->next &&
      size <= (*link)->next->capacity) {
    shell_source_stack_block_t *small = *link, *large = small->next;
    small->next = large->next;
    large->next = small;
    *link = large;
  }
  if (!*link || size > (*link)->capacity) {
    size_t capacity = source_block_capacity(size);
    if (!capacity) {
      /* No allocation was attempted: the requested page-rounded block
       * cannot be represented, which is a capacity refusal, not ENOMEM. */
      shell_source_structural_fail();
      return NULL;
    }
    shell_source_stack_block_t *fresh = malloc(sizeof(*fresh) + capacity);
    if (!fresh)
      goto exhausted;
    fresh->next = *link;
    fresh->capacity = capacity;
    *link = fresh;
  }
  source_operation.record_block = *link;
  source_operation.record_used = size;
  return (*link)->data;
exhausted:
  source_operation.allocation_failed = true;
  source_operation.scratch_exhausted = true;
  return NULL;
}

void shell_source_record_release(shell_source_record_mark_t mark) {
  /* A nested walk leaves its records: an outer walk may have queued a task
   * from inside it, above this mark. The outermost walk frees them all. */
  if (--source_operation.record_walks)
    return;
  source_operation.free_metadata_tasks = NULL;
  source_operation.record_end = mark.end;
  source_operation.record_block = mark.block;
  source_operation.record_used = mark.used;
  /* An operation keeps the blocks above the mark for its next walk; outside
   * one nothing does. */
  if (source_operation.depth)
    return;
  shell_source_stack_block_t **link =
      mark.block ? &mark.block->next : &source_operation.record_blocks;
  shell_source_stack_block_t *blocks = *link;
  *link = NULL;
  source_blocks_release(blocks);
}

void shell_source_structural_fail(void) {
  if (source_operation.depth)
    source_operation.structural_exhausted = true;
}

bool shell_source_structural_exhausted(void) {
  return source_operation.depth && source_operation.structural_exhausted;
}

shell_source_limits_t shell_source_limits_save(void) {
  shell_source_limits_t limits = {source_work.remaining, source_work.exhausted,
                                  0};
  limits.limits = (unsigned char)((source_operation.structural_exhausted
                                       ? SHELL_SOURCE_LIMIT_STRUCTURAL
                                       : 0) |
                                  (source_operation.scratch_exhausted
                                       ? SHELL_SOURCE_LIMIT_SCRATCH
                                       : 0));
  return limits;
}

void shell_source_limits_restore(shell_source_limits_t limits) {
  source_work.remaining = limits.work_remaining;
  source_work.exhausted = limits.work_exhausted;
  source_operation.structural_exhausted =
      (limits.limits & SHELL_SOURCE_LIMIT_STRUCTURAL) != 0;
  source_operation.scratch_exhausted =
      (limits.limits & SHELL_SOURCE_LIMIT_SCRATCH) != 0;
}

/* Keep the byte-based budget when searching in spans. The extra byte
 * allowed by probe_limit produces the same refusal as a scalar scan. */
static SHELL_NONNULL(1, 3, 4) bool source_array_next_open(
    const char *source, size_t length, size_t *position, const char **bracket) {
  const char *begin = source + *position;
  size_t limit = shell_source_work_probe_limit(length - *position);
  if (!limit)
    return false;
  *bracket = memchr(begin, '[', limit);
  size_t examined = *bracket ? (size_t)(*bracket - begin) + 1 : limit;
  SHELL_SOURCE_WORD_SCAN(examined);
  *position += examined;
  return !shell_source_work_exhausted();
}

/* Reserve persistent facts from the arena's tail. Temporary source-scratch
 * marks release only its front; they cannot overwrite the index while
 * unwinding. Counting and filling are two linear storage-preparation passes,
 * not syntax validation. Ordinary bracket data is deliberately allowed to
 * overreserve. */
static bool source_array_index_prepare(void) {
  shell_source_array_index_t *index = &source_operation.arrays;
  /* A previous depth refusal does not prevent a later shallower lookup.
   * Work and scratch failure do prevent preparation or publication. */
  if (shell_source_work_exhausted() || source_operation.scratch_exhausted)
    return false;
  if (index->prepared)
    return true;
  const char *source = (const char *)source_operation.workspace_begin;
  size_t length =
      source_operation.workspace_end - source_operation.workspace_begin;
  /* Allocating adapters already measured this immutable view. Zero can mean
   * unmeasured: a requested opening bracket proves the count is nonzero. */
  size_t count = index->count;
  if (!count) {
    for (size_t i = 0; i < length;) {
      const char *bracket;
      if (!source_array_next_open(source, length, &i, &bracket))
        return false;
      count += bracket != NULL;
    }
  }
  size_t capacity = source_operation.workspace_size;
  shell_source_array_boundary_t *entries = source_inline_arrays();
  if (count > SHELL_SOURCE_INLINE_ARRAYS || source_operation.workspace) {
    size_t alignment = _Alignof(shell_source_array_boundary_t);
    if (!source_operation.workspace || count > SIZE_MAX / sizeof(*entries))
      goto exhausted;
    size_t bytes = count * sizeof(*entries);
    uintptr_t base = (uintptr_t)source_operation.workspace;
    if (bytes > capacity)
      goto exhausted;
    uintptr_t at = (base + capacity - bytes) & ~(uintptr_t)(alignment - 1);
    if (at < base || at - base < source_operation.scratch_used)
      goto exhausted;
    capacity = at - base;
    entries = (shell_source_array_boundary_t *)at;
  }
  size_t entry = 0;
  for (size_t i = 0; i < length;) {
    const char *bracket;
    if (!source_array_next_open(source, length, &i, &bracket))
      return false;
    if (bracket)
      entries[entry++] =
          (shell_source_array_boundary_t){.key = (uintptr_t)bracket};
  }
  /* Deferred syntax validation can restore limits from before a failed
   * reservation or scan. Commit the tail reservation and the index only
   * after every entry is initialized. A retry can reuse the same arena. */
  source_operation.workspace_size = capacity;
  index->count = count;
  if (entries != source_inline_arrays())
    index->entries = entries;
  index->prepared = true;
  return true;
exhausted:
  source_operation.scratch_exhausted = true;
  return false;
}

shell_source_array_boundary_t *
shell_source_array_boundary(const char *opening) {
  if (shell_source_allocation_failed() || !source_array_index_prepare())
    return NULL;
  shell_source_array_index_t *index = &source_operation.arrays;
  shell_source_array_boundary_t *entries =
      index->entries ? index->entries : source_inline_arrays();
  uintptr_t key = (uintptr_t)opening;
  size_t low = 0, high = index->count;
  while (low < high) {
    size_t mid = low + (high - low) / 2;
    uintptr_t candidate = entries[mid].key;
    if (candidate == key)
      return &entries[mid];
    if (candidate < key)
      low = mid + 1;
    else
      high = mid;
  }
  /* A foreign view must never use (or overwrite) another bracket's facts. */
  source_operation.scratch_exhausted = true;
  return NULL;
}

/* A public iterator can outlive one next() operation. Its supplied workspace
 * retains the same private facts between calls; no iterator/result grows to
 * own them. Small default iterations have at most eight bracket candidates,
 * so recreating their bounded inline index cannot cause quadratic work. */
typedef struct {
  shell_source_array_index_t arrays;
  size_t scratch_size;
} source_iterator_workspace_t;

static SHELL_NONNULL(1) void source_iterator_workspace_save(
    void *workspace, size_t workspace_size) {
  source_iterator_workspace_t saved = {source_operation.arrays,
                                       source_operation.workspace_size};
  if (!saved.arrays.entries)
    saved.arrays = (shell_source_array_index_t){0};
  memcpy((char *)workspace + workspace_size - sizeof(saved), &saved,
         sizeof(saved));
}

shell_source_scope_t shell_source_scope_begin(const char *input,
                                              size_t length) {
  shell_source_scope_t previous = source_operation.scope;
  source_operation.scope = (shell_source_scope_t){
      (uintptr_t)input, (uintptr_t)input + length, (uintptr_t)input};
  return previous;
}

void shell_source_scope_end(shell_source_scope_t previous) {
  source_operation.scope = previous;
}

void shell_source_scope_frontier(const char *input, size_t position) {
  /* A separate word-view iterator must not advance its enclosing body. This
   * selects the scratch owner; it does not validate a source/parse contract. */
  if (input && (uintptr_t)input == source_operation.scope.begin)
    source_operation.scope.frontier = (uintptr_t)input + position;
}

static SHELL_NONNULL(1) bool source_operation_contains(const char *input,
                                                       size_t length) {
  uintptr_t begin = (uintptr_t)input;
  return source_operation.depth != 0 && begin >= source_operation.begin &&
         begin <= source_operation.end &&
         length <= source_operation.end - begin;
}

/* The first slot of a boundary fact. It is a function of the offset from the
 * operation's start and the kind, never of the address: the same source must
 * collide the same way wherever the caller placed it, or the work a parse does
 * would vary with the allocator and address-space randomization. Nearby
 * offsets deliberately map to nearby slots: the probe window around a new
 * boundary then holds its just-completed siblings, which it may replace
 * (source_index_entry), so a short tail keeps its own boundaries behind long
 * siblings. key lies in [source_operation.begin, source_operation.end]. */
static size_t source_index_slot(uintptr_t key, unsigned kind, uintptr_t context,
                                size_t context_length) {
  size_t offset = (size_t)(key - source_operation.begin);
  size_t secondary = context ? (size_t)(context - source_operation.begin) : 0;
  return ((offset >> 3) ^ offset ^ (kind * 31u) ^ secondary ^ context_length) %
         SHELL_SOURCE_INDEX_CAPACITY;
}

/* Find the entry for a key. With incoming_span, an unused generation slot or
 * the shortest completed boundary that the incoming span outranks may be
 * taken for an insertion. A NULL incoming_span is a pure lookup: only an
 * exact match is returned and no slot is offered for eviction. */
static SHELL_NONNULL(1) source_index_entry_t *source_index_entry(
    const char *input, size_t length, size_t position, unsigned kind,
    uintptr_t context, size_t context_length, const size_t *incoming_span) {
  if (!source_operation.index || !source_operation_contains(input, length))
    return NULL;
  uintptr_t key = (uintptr_t)input + position;
  size_t slot = source_index_slot(key, kind, context, context_length);
  source_index_entry_t *available = NULL, *shortest = NULL;
  size_t smallest = SIZE_MAX;
  for (size_t probe = 0; probe < SHELL_SOURCE_INDEX_PROBES; probe++) {
    source_index_entry_t *entry = &source_operation.index->entries[slot];
    if (entry->generation != source_operation.generation)
      return incoming_span ? (available ? available : entry) : NULL;
    if (entry->key == key && entry->kind == kind && entry->context == context &&
        entry->context_length == context_length)
      return entry;
    if (!incoming_span)
      goto advance;
    uintptr_t after = entry->value;
    /* Completed siblings and facts outside the current body must not crowd
     * out its boundaries. Enclosing boundaries stay live while a child owns
     * the scratch. Keep probing for an exact hit before reusing a slot,
     * preserving collision chains. */
    if (!available && (after < source_operation.scope.begin ||
                       entry->key > source_operation.scope.end ||
                       (entry->key >= source_operation.scope.begin &&
                        after <= source_operation.scope.frontier)))
      available = entry;
    if (!available && (!shortest || after - entry->key < smallest)) {
      smallest = after - entry->key;
      shortest = entry;
    }
  advance:
    slot = (slot + 1) % SHELL_SOURCE_INDEX_CAPACITY;
  }
  /* Do not evict a longer completed boundary for a shorter sibling. */
  return available
             ? available
             : (incoming_span && *incoming_span >= smallest ? shortest : NULL);
}

static SHELL_NONNULL(1, 7, 8) bool source_index_get(
    const char *input, size_t length, size_t position, unsigned kind,
    uintptr_t context, size_t context_length, size_t *value, size_t *height) {
  source_index_entry_t *entry = source_index_entry(
      input, length, position, kind, context, context_length, NULL);
  if (!entry)
    return false;
  *value = entry->value - (uintptr_t)input;
  *height = entry->height;
  return true;
}

static SHELL_NONNULL(1) void source_index_put(const char *input, size_t length,
                                              size_t position, unsigned kind,
                                              uintptr_t context,
                                              size_t context_length,
                                              size_t value, size_t height) {
  size_t span = value - position;
  source_index_entry_t *entry = source_index_entry(
      input, length, position, kind, context, context_length, &span);
  if (!entry)
    return;
  *entry = (source_index_entry_t){.key = (uintptr_t)input + position,
                                  .value = (uintptr_t)input + value,
                                  .context = context,
                                  .context_length = context_length,
                                  .kind = kind,
                                  .height = height,
                                  .generation = source_operation.generation};
}

bool shell_source_index_get(const char *input, size_t length, size_t position,
                            unsigned kind, size_t *value, size_t *height) {
  return source_index_get(input, length, position, kind, 0, 0, value, height);
}

void shell_source_index_put(const char *input, size_t length, size_t position,
                            unsigned kind, size_t value, size_t height) {
  source_index_put(input, length, position, kind, 0, 0, value, height);
}

bool shell_source_heredoc_index_get(const char *input, size_t length,
                                    size_t body_start, const char *word,
                                    size_t word_length, bool strip_tabs,
                                    size_t *body_end,
                                    size_t *delimiter_length) {
  unsigned kind = strip_tabs ? SHELL_SOURCE_INDEX_HEREDOC_BODY_STRIP
                             : SHELL_SOURCE_INDEX_HEREDOC_BODY;
  if (source_index_get(input, length, body_start, kind, (uintptr_t)word,
                       word_length, body_end, delimiter_length) &&
      *body_end <= length && *delimiter_length <= length - *body_end)
    return true;
  /* An EOF match cannot establish a complete logical line in a different
   * bounded view, even if its final physical byte is an escaped LF. */
  kind = strip_tabs ? SHELL_SOURCE_INDEX_HEREDOC_BODY_STRIP_EOF
                    : SHELL_SOURCE_INDEX_HEREDOC_BODY_EOF;
  return source_index_get(input, length, body_start, kind, (uintptr_t)word,
                          word_length, body_end, delimiter_length) &&
         *body_end <= length && *delimiter_length == length - *body_end;
}

void shell_source_heredoc_index_put(const char *input, size_t length,
                                    size_t body_start, const char *word,
                                    size_t word_length, bool strip_tabs,
                                    size_t body_end, size_t delimiter_length) {
  unsigned kind;
  if (body_end + delimiter_length == length)
    kind = strip_tabs ? SHELL_SOURCE_INDEX_HEREDOC_BODY_STRIP_EOF
                      : SHELL_SOURCE_INDEX_HEREDOC_BODY_EOF;
  else
    kind = strip_tabs ? SHELL_SOURCE_INDEX_HEREDOC_BODY_STRIP
                      : SHELL_SOURCE_INDEX_HEREDOC_BODY;
  source_index_put(input, length, body_start, kind, (uintptr_t)word,
                   word_length, body_end, delimiter_length);
}

bool shell_source_operation_bytes_admitted(const char *source, size_t length) {
  return source_operation.bytes_prechecked &&
         source_operation_contains(source, length);
}

void shell_source_operation_note_admitted(const char *source, size_t length) {
  if (source_operation.depth != 0 &&
      (uintptr_t)source == source_operation.begin &&
      length == source_operation.end - source_operation.begin)
    source_operation.bytes_prechecked = true;
}

void shell_source_iterator_begin(shell_source_iterator_scope_t *previous,
                                 const char *source, size_t length,
                                 void **workspace, size_t *workspace_size,
                                 bool initialize, max_align_t *storage,
                                 size_t storage_words) {
  shell_source_operation_begin_with(source, length, storage, storage_words);
  bool independent = source_operation.depth == 1;
  if (initialize &&
      (!independent ||
       *workspace_size <=
           SHELL_SOURCE_INLINE_SCRATCH + sizeof(source_iterator_workspace_t))) {
    *workspace = NULL;
    *workspace_size = 0;
  }
  shell_source_workspace_begin(&previous->workspace, source, length, *workspace,
                               *workspace_size);
  previous->persistent = independent && *workspace;
  if (previous->persistent) {
    if (initialize)
      source_operation.workspace_size -= sizeof(source_iterator_workspace_t);
    else {
      source_iterator_workspace_t saved;
      memcpy(&saved, (char *)*workspace + *workspace_size - sizeof(saved),
             sizeof(saved));
      source_operation.workspace_size = saved.scratch_size;
      source_operation.arrays = saved.arrays;
    }
  }
}

void shell_source_iterator_end(const shell_source_iterator_scope_t *previous,
                               void *workspace, size_t workspace_size) {
  if (previous->persistent)
    source_iterator_workspace_save(workspace, workspace_size);
  shell_source_workspace_end(&previous->workspace);
  shell_source_operation_end();
}
