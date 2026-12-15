#ifndef SHELL_SOURCE_RUNTIME_INTERNAL_H
#define SHELL_SOURCE_RUNTIME_INTERNAL_H

#include "shell_tokenizer.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Operation-local lexical index. Delimiter consumers reuse source boundaries
 * found during the forward nested walk instead of balancing each ancestor's
 * suffix again. Entries refer only to the immutable root span and expire at
 * the end of the outer operation; this is not caller-consistency validation.
 * No public result owns this index or grows to carry it. */
enum {
  SHELL_SOURCE_INDEX_PARENS = 1,
  SHELL_SOURCE_INDEX_PARAMETER,
  SHELL_SOURCE_INDEX_DOUBLE_QUOTE,
  SHELL_SOURCE_INDEX_ARITHMETIC = 5,
  SHELL_SOURCE_INDEX_HEREDOC_BODY,
  SHELL_SOURCE_INDEX_UNCLOSED_PARENS,
  SHELL_SOURCE_INDEX_BACKTICK,
  SHELL_SOURCE_INDEX_UNCLOSED_BACKTICK,
  SHELL_SOURCE_INDEX_LITERAL_FRAGMENT,
  SHELL_SOURCE_INDEX_ARITHMETIC_BODY,
  SHELL_SOURCE_INDEX_UNCLOSED_ARITHMETIC_BODY,
  /* An extglob body is pattern text, not a shell fragment: the same `(` has a
   * different extent, so its facts never share the parenthesis entries. */
  SHELL_SOURCE_INDEX_EXTGLOB,
  SHELL_SOURCE_INDEX_UNCLOSED_EXTGLOB,
  SHELL_SOURCE_INDEX_ADJACENT_PROCESS,
  SHELL_SOURCE_INDEX_UNCLOSED_ADJACENT_PROCESS,
  /* A match at a bounded view's end may depend on that exact EOF. */
  SHELL_SOURCE_INDEX_HEREDOC_BODY_EOF,
  SHELL_SOURCE_INDEX_HEREDOC_BODY_STRIP,
  SHELL_SOURCE_INDEX_HEREDOC_BODY_STRIP_EOF,
  /* Compound-array parentheses own index punctuation and element words. */
  SHELL_SOURCE_INDEX_ARRAY_PARENS,
  SHELL_SOURCE_INDEX_UNCLOSED_ARRAY_PARENS,
};
typedef struct {
  uintptr_t begin, end, frontier;
} shell_source_scope_t;
/* Private backing, owned by one operation. Graphs reserve it in their existing
 * workspace; allocation-free defaults lease the bounded TLS instance. */
#define SHELL_SOURCE_INDEX_CAPACITY 4096u
typedef struct {
  uintptr_t key, context;
  size_t value, height, context_length;
  unsigned kind, generation;
} shell_source_index_entry_t;
typedef struct {
  shell_source_index_entry_t entries[SHELL_SOURCE_INDEX_CAPACITY];
} shell_source_index_t;
/* Non-evicting subscript facts. Entries are ordered by source offset, so an
 * unsuccessful outer candidate cannot make nested candidates rescan it.
 * parent is temporary linkage for the iterative matching walk. */
typedef struct shell_source_array_boundary {
  uintptr_t key, after, failed_end;
  /* Maximum nested-child heights; raw brackets are iterative. Keep
   * committed facts separate from a walk of a clipped source view. */
  size_t height, failed_height, walk_height;
  struct shell_source_array_boundary *parent;
} shell_source_array_boundary_t;
#define SHELL_SOURCE_INLINE_ARRAYS 8u
#define SHELL_SOURCE_INLINE_SCRATCH 256u
/* Temporary value storage per source byte, including one bounded ambiguous
 * test grammar chart in addition to retained decoded arguments and nodes. */
enum { SHELL_SOURCE_VALUE_SCRATCH_FACTOR = 192 };
typedef struct {
  shell_source_array_boundary_t *entries;
  size_t count;
  bool prepared;
} shell_source_array_index_t;

typedef struct {
  size_t remaining;
  unsigned depth;
  bool exhausted;
} shell_source_work_t;

typedef struct shell_source_stack_block shell_source_stack_block_t;
typedef struct {
  shell_source_stack_block_t *block;
  size_t used;
} shell_source_stack_mark_t;
typedef struct {
  size_t end;
  shell_source_stack_block_t *block;
  size_t used;
} shell_source_record_mark_t;

/* The traversal stack is a list of buffers. Its first node is the frame
 * buffer below, on the stack of the top-level entry; when a frame no longer
 * fits, pushes continue in heap blocks chained after it, and when a rewind
 * returns into it they go back to it. One draft collector body takes about
 * 9.8 KiB. Records grow down from the other end of the buffer. Frames and
 * records spill into separate heap blocks when they run out of room. */
#define SHELL_SOURCE_INLINE_STACK (16u * 1024u)
#define SHELL_SOURCE_INLINE_WORDS                                              \
  ((SHELL_SOURCE_INLINE_STACK + sizeof(max_align_t) - 1) / sizeof(max_align_t))

typedef struct {
  uintptr_t begin, end;
  shell_source_scope_t scope;
  unsigned depth, generation;
  bool bytes_prechecked, owns_default_index;
  shell_source_index_t *index;
  struct shell_source_local_storage *local;
  shell_source_array_boundary_t *inline_arrays;
  void *workspace;
  uintptr_t workspace_begin, workspace_end;
  size_t workspace_size, scratch_used;
  /* Live private bytes reserved by an enclosing scope while an external
   * arena is active. A foreign view must not reuse those bytes. */
  size_t private_reserved;
  bool scratch_exhausted, structural_exhausted, allocation_failed;
  void *owned_workspace;
  /* The traversal stack: NULL denotes the frame buffer, a block denotes
   * itself. Blocks are chained in allocation order. */
  shell_source_stack_block_t *stack_blocks;
  shell_source_stack_mark_t stack_top;
  /* The frame buffer of the outermost operation; NULL without one. */
  unsigned char *inline_storage;
  size_t inline_capacity;
  /* How far live frames reach into the frame buffer while the top is in a
   * block. A record must stay above them. */
  size_t inline_live;
  /* Records: end is the frame buffer offset of the lowest one. Past the
   * frames they take blocks, which the operation keeps until it ends. The
   * chain leads from the first one through the current one to the ones
   * after it; the current one is filled from its start. */
  size_t record_end;
  shell_source_stack_block_t *record_blocks;
  shell_source_stack_block_t *record_block;
  size_t record_used;
  /* Walks that hold records. The outermost one's release frees them. */
  unsigned record_walks;
  struct word_region_metadata_task *free_metadata_tasks;
  shell_source_array_index_t arrays;
  shell_source_work_t suspended_work;
} shell_source_operation_t;

/* The mutable backing of a source operation must remain address-stable even
 * while its metadata is suspended for an independent parser. */
typedef struct shell_source_local_storage {
  unsigned char scratch[SHELL_SOURCE_INLINE_SCRATCH];
  shell_source_array_boundary_t arrays[SHELL_SOURCE_INLINE_ARRAYS];
} shell_source_local_storage_t;
typedef struct {
  shell_source_operation_t previous;
  shell_source_local_storage_t local;
} shell_source_suspension_t;
#ifdef __cplusplus
extern "C" {
#endif
/* A composite analysis may enclose several source operations in one budget.
 * The outermost scope derives the allowance from the complete source length.
 * Contained calls consume that allowance and never reset it. */
void shell_source_work_begin(size_t length);
void shell_source_work_end(void);
bool shell_source_work_charge(size_t units);
bool shell_source_work_exhausted(void);
/* Limit a bulk lexical probe to the available work plus its first unpayable
 * byte. The caller charges the actual inspected prefix, so an early match
 * keeps the unused budget. Zero means no work after an earlier refusal. */
size_t shell_source_work_probe_limit(size_t length);
/* Mark an active analysis exhausted at an input-size boundary. */
void shell_source_work_fail(void);
/* Reduce an active scope's remaining allowance. */
void shell_source_work_limit(size_t units);
/* True while a source operation is active: one begun now would be nested. */
bool shell_source_operation_active(void);
/* Declares the frame buffer for the operation begun next. Only a top-level
 * entry declares it: nested code shares the enclosing operation's. A nested
 * entry declares one word instead and its buffer is not used. The buffer
 * needs no initialization: a frame initializes what it reads. Its block must
 * not end before the operation does. Use in C sources only. */
#define SHELL_SOURCE_INLINE_STORAGE(name)                                      \
  max_align_t                                                                  \
      name[shell_source_operation_active() ? 1u : SHELL_SOURCE_INLINE_WORDS]
/* Begin the operation on the buffer `name` so declared. */
#define SHELL_SOURCE_OPERATION_BEGIN(name, input, length)                      \
  shell_source_operation_begin_with((input), (length), (name),                 \
                                    sizeof(name) / sizeof *(name))
#define SHELL_SOURCE_OPERATION_BEGIN_OWNED(name, input, length)                \
  shell_source_operation_begin_owned_with((input), (length), (name),           \
                                          sizeof(name) / sizeof *(name))
/* storage takes the frames of the operation while they fit, when this is the
 * outermost operation; a nested one shares its parent's buffer and ignores
 * it. */
void shell_source_operation_begin_with(const char *input, size_t length,
                                       max_align_t *storage,
                                       size_t storage_words)
    SHELL_NONNULL(1, 3);
void shell_source_operation_begin(const char *input, size_t length)
    SHELL_NONNULL(1);
/* The root graph adapter already has a successful strict parse or qualified
 * draft prefix for exactly this operation's immutable root. Transfer its
 * byte-admission guarantee without traversing the source. Error/truncated
 * results establish no such guarantee. Independent callbacks do not inherit
 * it; nested implementation views share their root's proof. */
void shell_source_operation_prechecked(void);
void shell_source_operation_end(void);
/* Allocating adapters reserve one operation-owned arena, reused by internal
 * views and released by operation_end. Persistent bracket facts and temporary
 * conditional value analysis have simultaneous capacity. False means allocation
 * or bounded resource failure; the attempted operation has been unwound.
 * Allocation-free boundaries never call this. */
bool shell_source_operation_begin_owned(const char *input, size_t length)
    SHELL_NONNULL(1);
/* Typed allocating entry: SHELL_OK begins an operation; ENOMEM reports a
 * failed reservation and ETRUNC reports shared resource exhaustion. On failure
 * the attempted operation is unwound, preserving any enclosing scope. */
shell_error_t shell_source_operation_begin_owned_with(const char *input,
                                                      size_t length,
                                                      max_align_t *storage,
                                                      size_t storage_words)
    SHELL_NONNULL(1, 3);
/* Internal consumers explicitly share this operation. Application callbacks
 * suspend it instead: their public calls are independent validation domains,
 * even when their input overlaps the enclosing source. The suspended
 * operation's private scratch and array facts stay live and unchanged. The
 * caller-owned suspension object must stay at the same address until restore,
 * and all independent operations must have ended before restore. */
void shell_source_operation_suspend(shell_source_suspension_t *suspension)
    SHELL_NONNULL(1);
void shell_source_operation_restore(const shell_source_suspension_t *suspension)
    SHELL_NONNULL(1);
/* Bind initialized operation-local backing before any source traversal. The
 * required index is writable, aligned, and lives through the operation. */
void shell_source_operation_index(shell_source_index_t *index) SHELL_NONNULL(1);
/* Borrow optional additional scratch for this operation. NULL/zero keeps the
 * bounded private default. Contained consumers inherit their owner's buffer;
 * foreign views start a new array-index domain but cannot overwrite live
 * scratch in an enclosing scope. A different external buffer must be disjoint
 * from all live ancestor arenas. Reusing the current buffer preserves its
 * active scratch and tail reservations. Application callbacks have independent
 * operations regardless of overlap. */
typedef struct {
  void *buffer;
  size_t size, used, private_reserved;
  bool exhausted, inherit;
  uintptr_t begin, end;
  shell_source_array_index_t arrays;
  bool share_arrays;
  shell_source_array_boundary_t *previous_inline_arrays;
  shell_source_array_boundary_t inline_arrays[SHELL_SOURCE_INLINE_ARRAYS];
} shell_source_workspace_scope_t;
/* The scope is caller-owned storage, not a copyable token: a foreign view
 * may use its inline array facts until the matching end/discard. */
void shell_source_workspace_begin(shell_source_workspace_scope_t *previous,
                                  const char *source, size_t length,
                                  void *buffer, size_t size)
    SHELL_NONNULL(1, 2);
/* Bind caller storage even below the temporary inline-scratch threshold.
 * buffer is required, including for zero capacity; exhaustion never falls
 * back to operation-local storage. Retained consumers preserve its lifetime. */
void shell_source_workspace_begin_retained(
    shell_source_workspace_scope_t *previous, const char *source, size_t length,
    void *buffer, size_t size) SHELL_NONNULL(1, 2, 4);
void shell_source_workspace_end(const shell_source_workspace_scope_t *previous)
    SHELL_NONNULL(1);
/* Discard a separately replaced arena after a failed allocation attempt.
 * No result or scratch pointer from the discarded scope may survive. Restore
 * its parent's scratch status; work and structural exhaustion stay sticky.
 * Allocating adapters may use this to retry with more storage. */
void shell_source_workspace_discard(
    const shell_source_workspace_scope_t *previous) SHELL_NONNULL(1);
size_t shell_source_scratch_mark(void);
void *shell_source_scratch_take(size_t size);
/* Reserve an aligned array within an active source operation. element_size
 * must be positive and alignment a nonzero power of two. Zero count permits
 * an empty span. Multiplication, padding overflow and capacity exhaustion
 * return NULL, set sticky exhaustion and leave the scratch mark unchanged.
 * Workspace sizing supplies capacity bounds; reservations check arithmetic
 * independently, including when callers provide smaller buffers. */
void *shell_source_scratch_take_array(size_t count, size_t element_size,
                                      size_t alignment);
void shell_source_scratch_release(size_t mark);
bool shell_source_scratch_exhausted(void);
/* Temporary traversal storage is internal. Operations can distinguish its
 * allocation failure from workspace and structural-capacity limits. */
bool shell_source_allocation_failed(void);
/* Classify the current operation's resource status at result boundaries.
 * Allocation failure takes precedence over bounded exhaustion. A successful
 * status does not establish a grammar judgment or validate caller storage. */
shell_error_t shell_source_resource_error(void);
/* Traversal frames share inline storage and heap spill blocks. The caller
 * supplies positive size and power-of-two alignment at most
 * _Alignof(max_align_t). Push returns aligned storage. Rewind to a mark from
 * the current traversal, at or below its current top. A nested walk rewinds
 * before returning, including on failure. A lexical scope can end with frames
 * still live. Allocation failure returns NULL and is sticky during an active
 * source operation. Unrepresentable block sizes are structural refusals,
 * without an allocation attempt. */
shell_source_stack_mark_t shell_source_stack_mark(void);
void *shell_source_stack_push(size_t size, size_t alignment);
void shell_source_stack_rewind(shell_source_stack_mark_t mark);
/* A record is traversal storage that no rewind releases, so a task queued
 * from inside a nested walk outlives that walk's rewind. A walk takes a mark
 * with shell_source_record_walk() and ends with shell_source_record_release()
 * at that mark. Walks nest, and a task may be queued for an outer walk from
 * inside a nested one: a nested walk therefore keeps its records until the
 * outermost walk ends. Size, alignment, the returned storage and failure are
 * as for a frame push. The blocks records take are the operation's until it
 * ends; a release leaves them for the next walk. Outside an operation no
 * walk is nested, so a release frees the blocks at once. */
shell_source_record_mark_t shell_source_record_walk(void);
/* Metadata walks within one outer walk share a free list. Only records
 * allocated by shell_source_record_push may join it. */
struct word_region_metadata_task **shell_source_metadata_free_list(void);
void *shell_source_record_push(size_t size, size_t alignment);
void shell_source_record_release(shell_source_record_mark_t mark);
/* The records of the current traversal: for a check that a call leaves them
 * where it found them. */
shell_source_record_mark_t shell_source_record_mark(void);
/* Structural capacity is independent of the shared work and scratch budgets.
 * A failed bounded probe is not a proof of missing or malformed syntax. Keep
 * the refusal sticky through the enclosing public analysis, but allow other
 * lexical probes to finish without poisoning their delimiter cache facts. */
void shell_source_structural_fail(void);
bool shell_source_structural_exhausted(void);
/* The limits every scan of one operation shares: the work budget and the
 * structural and scratch limits. A walk that defers part of itself saves them
 * when it defers and restores them when that part runs, so the part sees the
 * limits of the earlier moment. Work depth and allocation failure
 * are never restored. */
enum { SHELL_SOURCE_LIMIT_STRUCTURAL = 1, SHELL_SOURCE_LIMIT_SCRATCH = 2 };
typedef struct {
  size_t work_remaining;
  bool work_exhausted;
  /* SHELL_SOURCE_LIMIT_* that are exhausted. */
  unsigned char limits;
} shell_source_limits_t;
shell_source_limits_t shell_source_limits_save(void);
void shell_source_limits_restore(shell_source_limits_t limits);
/* Enter one borrowed lexical body, restoring its enclosing body on exit.
 * Index capacity belongs to this active scope and its ancestors, not to facts
 * from arbitrary siblings inspected earlier in the operation. */
shell_source_scope_t shell_source_scope_begin(const char *input, size_t length)
    SHELL_NONNULL(1);
void shell_source_scope_end(shell_source_scope_t previous);
/* A lexical iterator consumes its current scope in source order. Matching a
 * delimiter does not advance this frontier: its children have not been
 * consumed yet. NULL denotes an inactive/empty diagnostic iterator. */
void shell_source_scope_frontier(const char *input, size_t position);
bool shell_source_index_get(const char *input, size_t length, size_t position,
                            unsigned kind, size_t *value, size_t *height)
    SHELL_NONNULL(1, 5, 6);
void shell_source_index_put(const char *input, size_t length, size_t position,
                            unsigned kind, size_t value, size_t height)
    SHELL_NONNULL(1);
/* A body boundary also depends on which declaration is being framed. A
 * tentative lexical view can encounter the same body start with a different
 * pending declaration. Its complete delimiter span and strip-tabs mode
 * identify the declaration within this immutable source. */
bool shell_source_heredoc_index_get(const char *input, size_t length,
                                    size_t body_start, const char *word,
                                    size_t word_length, bool strip_tabs,
                                    size_t *body_end, size_t *delimiter_length)
    SHELL_NONNULL(1, 4, 7, 8);
void shell_source_heredoc_index_put(const char *input, size_t length,
                                    size_t body_start, const char *word,
                                    size_t word_length, bool strip_tabs,
                                    size_t body_end, size_t delimiter_length)
    SHELL_NONNULL(1, 4);
/* opening identifies a known opening bracket in this workspace's immutable
 * source view. NULL reports unavailable bookkeeping scratch, not a syntax
 * error. Returned storage lasts through its owning workspace scope (or the
 * operation for the root view), remains live during nested views and
 * suspensions, and is not evicted. */
shell_source_array_boundary_t *shell_source_array_boundary(const char *opening)
    SHELL_NONNULL(1);
/* Admission reuse is an operation fact. Only an admitted exact root grants
 * reuse to contained immutable spans; unrelated or suspended operations do not.
 * note_admitted records successful byte admission without scanning source. */
bool shell_source_operation_bytes_admitted(const char *source, size_t length)
    SHELL_NONNULL(1);
void shell_source_operation_note_admitted(const char *source, size_t length)
    SHELL_NONNULL(1);

/* An iterator borrows its source and optional workspace. Initialization may
 * clear unusable workspace fields; advancement restores its saved facts.
 * A non-NULL buffer supplies workspace_size exclusively borrowed bytes and
 * stays live through the scope. Advancement requires its initialized facts.
 * The returned scope must be ended once, after the iterator's work, with the
 * same workspace fields. Required field pointers reference distinct storage.
 * The caller lends storage_words aligned frame slots until iterator_end. */
typedef struct {
  shell_source_workspace_scope_t workspace;
  bool persistent;
} shell_source_iterator_scope_t;
void shell_source_iterator_begin(shell_source_iterator_scope_t *previous,
                                 const char *source, size_t length,
                                 void **workspace, size_t *workspace_size,
                                 bool initialize, max_align_t *storage,
                                 size_t storage_words)
    SHELL_NONNULL(1, 2, 4, 5, 7);
void shell_source_iterator_end(const shell_source_iterator_scope_t *previous,
                               void *workspace, size_t workspace_size)
    SHELL_NONNULL(1);
#ifdef __cplusplus
}
#endif

#endif
