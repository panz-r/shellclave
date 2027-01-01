#include "shell_activation_internal.h"
#include "shell_source_internal.h"
#include <string.h>

shell_dep_error_t act_fd_seed(unsigned read_mask, unsigned write_mask,
                              shell_act_fds_t *out) {
  if ((read_mask | write_mask) >> SHELL_ACT_FDS)
    return SHELL_DEP_EUNMODELED;
  shell_act_fds_t f = {0};
  for (unsigned i = 0; i < SHELL_ACT_FDS; i++) {
    unsigned bit = 1u << i;
    if ((read_mask | write_mask) & bit)
      f.slot[i] = (shell_act_fd_t){.origin = i + 1,
                                   .readable = (read_mask & bit) != 0,
                                   .writable = (write_mask & bit) != 0};
  }
  *out = f;
  return SHELL_DEP_OK;
}
bool act_fd_dup(shell_act_fds_t *f, unsigned dst, unsigned src) {
  if (!f->slot[src].origin)
    return false;
  f->slot[dst] = f->slot[src];
  return true;
}
void act_fd_close(shell_act_fds_t *f, unsigned dst) {
  f->slot[dst] = (shell_act_fd_t){0};
}
bool act_fd_move(shell_act_fds_t *f, unsigned dst, unsigned src) {
  if (!act_fd_dup(f, dst, src))
    return false;
  act_fd_close(f, src);
  return true;
}
void act_fd_open(shell_act_fds_t *f, unsigned dst, shell_act_access_t mode,
                 shell_source_span_t path, unsigned serial) {
  f->slot[dst] = (shell_act_fd_t){.origin = SHELL_ACT_FDS + serial,
                                  .path = path,
                                  .mode = mode,
                                  .readable = mode == SHELL_ACT_INPUT ||
                                              mode == SHELL_ACT_UPDATE,
                                  .writable = mode != SHELL_ACT_INPUT};
}
shell_dep_error_t act_fd_target(const act_jobs_t *jobs, const char *s,
                                act_word_t word, shell_act_args_t args,
                                shell_source_span_t *out) {
  if (word.role != ACT_LITERAL && word.role != ACT_NAMED &&
      word.role != ACT_INDEX && word.role != ACT_CHOICE &&
      word.role != ACT_ELEMENT)
    return SHELL_DEP_EUNMODELED;
  act_values_t values;
  shell_dep_error_t st =
      act_expand_bound(jobs, s, &word, 1, args, NULL, &values);
  if (st != SHELL_DEP_OK)
    return st;
  if (values.count != 1)
    return SHELL_DEP_EUNMODELED;
  *out = values.fields[0];
  return SHELL_DEP_OK;
}
shell_dep_error_t act_try_open(shell_act_fds_t *f, const shell_act_io_t *io,
                               const shell_act_open_t *q, bool *ok) {
  if (!io->resolve)
    return SHELL_DEP_EUNMODELED;
  shell_dep_error_t st = io->resolve(q, ok, io->context);
  if (st == SHELL_DEP_OK && *ok)
    act_fd_open(f, q->dst, q->mode, q->path, q->serial);
  return st;
}
shell_dep_error_t act_setup(const act_program_t *p, const act_op_t *op,
                            const act_jobs_t *jobs, shell_act_args_t args,
                            shell_act_report_t *report, shell_act_fds_t *f,
                            unsigned worker, bool *ok) {
  *ok = true;
  for (unsigned j = 0; j < op->actions; j++) {
    if (report->actions == ACT_STEPS ||
        (p->io->action_limit && report->actions == p->io->action_limit))
      return SHELL_DEP_ETRUNC;
    ++report->actions;
    const act_redir_t *a = p->redirect + op->first_action + j;
    if (a->kind == ACT_DUP)
      *ok = act_fd_dup(f, a->dst, a->src);
    else if (a->kind == ACT_MOVE)
      *ok = act_fd_move(f, a->dst, a->src);
    else if (a->kind == ACT_CLOSE)
      act_fd_close(f, a->dst);
    else {
      shell_act_open_t q = {.mask_known = jobs->creation != 0,
                            .mask = jobs->creation ? jobs->creation - 1u : 0,
                            .cwd = jobs->cwd,
                            .source = p->source,
                            .site = a->site,
                            .dst = a->dst,
                            .mode = a->mode,
                            .worker = worker,
                            .live = jobs->live,
                            .next_request = report->requests,
                            .launch = worker ? jobs->sites[worker - 1]
                                             : (shell_source_span_t){0},
                            .serial = ++report->opens};
      shell_dep_error_t st =
          act_fd_target(jobs, p->source, a->target, args, &q.path);
      if (st != SHELL_DEP_OK)
        return st;
      if (p->io->either && p->io->either(&q, p->io->context)) {
        if (!p->choose_open)
          return SHELL_DEP_EUNMODELED;
        *ok = p->choose_open(p->observer);
        if (*ok)
          act_fd_open(f, q.dst, q.mode, q.path, q.serial);
      } else
        st = act_try_open(f, p->io, &q, ok);
      if (st != SHELL_DEP_OK)
        return st;
      if (p->on_open) {
        st = p->on_open(p->observer, &q, *ok);
        if (st != SHELL_DEP_OK)
          return st;
      }
      if (*ok) {
        f->slot[q.dst].cwd = q.cwd;
        f->slot[q.dst].creation = jobs->creation;
      }
      if (*ok && a->both)
        f->slot[2] = f->slot[1];
    }
    if (!*ok) {
      if (!report->setup_failures)
        report->failed_action = a->site;
      ++report->setup_failures;
      break;
    }
  }
  if (*ok && op->pipe_both) {
    if (report->actions == ACT_STEPS ||
        (p->io->action_limit && report->actions == p->io->action_limit))
      return SHELL_DEP_ETRUNC;
    ++report->actions;
    *ok = act_fd_dup(f, 2, 1);
    if (!*ok) {
      if (!report->setup_failures)
        report->failed_action = op->site;
      ++report->setup_failures;
    }
  }
  return SHELL_DEP_OK;
}
bool act_fd_prefix(const char *s, unsigned at, unsigned end, unsigned *pos,
                   unsigned *dst) {
  size_t after;
  uint32_t n;
  shell_source_io_number_t type =
      shell_source_parse_io_number(s, at, end, &after, &n);
  if (type == SHELL_SOURCE_IO_NUMBER_OVERFLOW || n >= SHELL_ACT_FDS ||
      after == end || (s[after] != '<' && s[after] != '>'))
    return false;
  *pos = (unsigned)after;
  *dst = type == SHELL_SOURCE_IO_NUMBER_VALID ? n : (unsigned)(s[after] == '>');
  return true;
}
bool act_fd_parse(const char *s, unsigned start, unsigned end, act_redir_t *out,
                  unsigned *after) {
  act_redir_t r = {0};
  unsigned pos;
  if (start < end && s[start] == '&' && start + 1 < end &&
      s[start + 1] == '>') {
    r.both = true;
    r.dst = 1;
    pos = start + 1;
    if (pos + 1 < end && (s[pos + 1] == '&' || s[pos + 1] == '|'))
      return false;
  } else if (!act_fd_prefix(s, start, end, &pos, &r.dst))
    return false;
  bool input = s[pos++] == '<';
  bool duplicate = pos < end && s[pos] == '&';
  if (duplicate)
    ++pos;
  r.mode = input ? SHELL_ACT_INPUT : SHELL_ACT_TRUNCATE;
  if (!duplicate) {
    if (pos < end && s[pos] == '>') {
      r.mode = input ? SHELL_ACT_UPDATE : SHELL_ACT_APPEND;
      ++pos;
    } else if (!input && pos < end && s[pos] == '|')
      ++pos;
  }
  while (pos < end && (s[pos] == ' ' || s[pos] == '\t'))
    ++pos;
  size_t stop;
  if (pos == end || !shell_source_skip_shell_word(s, end, pos, &stop) ||
      stop <= pos)
    return false;
  shell_source_span_t word = {pos, (unsigned)stop - pos};
  if (duplicate) {
    if (word.length == 1 && s[pos] == '-')
      r.kind = ACT_CLOSE;
    else {
      if (!shell_ascii_digit((unsigned char)s[pos]) ||
          !(word.length == 1 || (word.length == 2 && s[pos + 1] == '-')))
        return false;
      r.src = (unsigned)(s[pos] - '0');
      r.kind = word.length == 1 ? ACT_DUP : ACT_MOVE;
      if (r.kind == ACT_MOVE && r.src == r.dst)
        return false;
    }
  } else if ((!act_operand(s, word, (shell_source_span_t){0}, &r.target) &&
              !act_choice_decode(s, word, &r.target) &&
              !(act_array_word(s, word, &r.target) &&
                r.target.role == ACT_ELEMENT)) ||
             r.target.role == ACT_VECTOR)
    return false;
  r.site = (shell_source_span_t){start, (unsigned)stop - start};
  *out = r;
  *after = (unsigned)stop;
  return true;
}
/* Bash classifies the whole simple command before the fork's
 * null-input step. File input and update count even on another fd.
 * For descriptor actions a close of zero or <&n on zero counts;
 * neither a move nor an output duplication is an input redirect. */
bool act_input_redirect(const act_program_t *p, const act_op_t *op) {
  for (unsigned j = 0; j < op->actions; j++) {
    const act_redir_t *a = p->redirect + op->first_action + j;
    if (a->kind == ACT_OPEN &&
        (a->mode == SHELL_ACT_INPUT || a->mode == SHELL_ACT_UPDATE))
      return true;
    if (!a->dst && (a->kind == ACT_CLOSE ||
                    (a->kind == ACT_DUP && a->mode == SHELL_ACT_INPUT)))
      return true;
  }
  return false;
}
/* IO lowering. */
