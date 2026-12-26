#ifndef SHELL_STATUS_H
#define SHELL_STATUS_H

/* Returning statuses, independent of failure codes and shell termination. */
enum {
  SHELL_STATUS_SUCCESS = 1u << 0,
  SHELL_STATUS_FAILURE = 1u << 1,
  SHELL_STATUS_EITHER = SHELL_STATUS_SUCCESS | SHELL_STATUS_FAILURE,
};

/* Noninteractive history-editor option identities. In a retained write
 * byte the low bits enable, and the same bits shifted by DISABLE_SHIFT
 * disable. These options do not change noninteractive parsing. */
enum {
  SHELL_EDITOR_HISTORY_VERIFY = 1u << 0,
  SHELL_EDITOR_HISTORY_REEDIT = 1u << 1,
  SHELL_EDITOR_OPTION_ALL = 3u,
  SHELL_EDITOR_DISABLE_SHIFT = 2,
  SHELL_EDITOR_WRITE_ALL =
      SHELL_EDITOR_OPTION_ALL |
      (SHELL_EDITOR_OPTION_ALL << SHELL_EDITOR_DISABLE_SHIFT),
  SHELL_EDITOR_QUERY_SHIFT = 4,
  SHELL_EDITOR_CONFIG_ALL = (1u << (SHELL_EDITOR_OPTION_ALL + 1u)) - 1u,
};

/* Known option values may be partial but cannot require both values. */
static inline int shell_editor_valid_request(unsigned request) {
  return !(request & ~SHELL_EDITOR_WRITE_ALL) &&
         !(request & (request >> SHELL_EDITOR_DISABLE_SHIFT) &
           SHELL_EDITOR_OPTION_ALL);
}

/* A configuration index is its exact enable mask. Return the bitset of
 * configurations satisfying the requested enable/disable lanes. */
static inline unsigned shell_editor_matching_configurations(unsigned request) {
  unsigned on = request & SHELL_EDITOR_OPTION_ALL;
  unsigned off = request >> SHELL_EDITOR_DISABLE_SHIFT;
  unsigned configurations = 0;
  for (unsigned config = 0; config <= SHELL_EDITOR_OPTION_ALL; ++config)
    if ((config & on) == on && !(config & off))
      configurations |= 1u << config;
  return configurations;
}

#endif
