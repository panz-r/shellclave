#ifndef SHELL_STATUS_H
#define SHELL_STATUS_H

/* Returning statuses, independent of failure codes and shell termination. */
enum {
  SHELL_STATUS_SUCCESS = 1u << 0,
  SHELL_STATUS_FAILURE = 1u << 1,
  SHELL_STATUS_EITHER = SHELL_STATUS_SUCCESS | SHELL_STATUS_FAILURE,
};

#endif
