#include "sg_alloc.h"
#include "sg_effect_internal.h"
#include "shell_bits_internal.h"
#include "shell_flow.h"
#include "shell_netstring.h"
#include "shell_processor.h"
#include "shell_word_internal.h"

#include <stdlib.h>
#include <string.h>

#include <xxhash.h>

enum {
  SG_FLOW_UNARY_COMMAND = 1u << 0,
  SG_FLOW_UNARY_ENV = 1u << 1,
  SG_FLOW_PRIOR = 1u << 2,
  SG_FLOW_CLEANUP = 1u << 3,
  SG_FLOW_ROUTE = 1u << 4,
  SG_FLOW_KEYED_PAIR = 1u << 5,
  SG_FLOW_UMASK = 1u << 6,
  SG_FLOW_PIPE_FAILURE = 1u << 7,
  SG_FLOW_OUTPUT_OPEN = 1u << 8,
  SG_FLOW_OPEN_BUDGET = 1u << 9,
  SG_FLOW_OPEN_KEY_PRIOR = 1u << 10,
  SG_FLOW_DECLARED_SETTING = 1u << 11,
  SG_FLOW_SCOPED_ORIGIN = 1u << 12,
  SG_FLOW_INPUT_OPEN = 1u << 13,
  SG_FLOW_SETUP_LIMIT = 1u << 14,
  SG_FLOW_PASSIVE_PIPE_OPEN = 1u << 15,
};

typedef enum {
  ROUTE_LABEL_DISTINCT,
  ROUTE_LABEL_DISTINCT_TWO,
  ROUTE_LABEL_DISTINCT_THREE,
  ROUTE_LABEL_REPEAT,
  ROUTE_LABEL_REPEAT_TWO,
  ROUTE_LABEL_QUERY_COUNT = ROUTE_LABEL_REPEAT + SHELL_FLOW_MAX_ATTEMPT_LIMIT,
} route_query_t;

enum { ENV_PREFIX_WIDTH = 4 };

typedef struct {
  sg_effect_rule_t rule;
  int rank;
  uint16_t flow_queries;
  union {
    uint8_t route_query;
    uint8_t pipeline_query;
  };
  uint8_t env_profile_count;
  union {
    uint16_t env_name_length;
    uint16_t pipeline_repeat;
    uint16_t env_profile_lengths[ENV_PREFIX_WIDTH];
    uint16_t pipe_profile_lengths[2u * ENV_PREFIX_WIDTH];
  };
} sg_effect_step_t;

struct sg_effect_plan {
  size_t count;
  uint32_t soft_launch_limits, hard_launch_limits;
  uint8_t launch_captures, pipeline_proof_phases, env_cache_width;
  uint32_t setup_limit_resources;
  bool setup_umask, umask_cover_violations, file_projection_reuse;
  bool exact_environment, source_origins;
  bool scalar_origins, cpu_limit_relation;
  sg_effect_step_t steps[];
};

static bool env_literal_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_ENV_LITERAL ||
         kind == SG_EFFECT_COMMAND_ENV_EFFECTIVE_LITERAL;
}

static bool effective_env_profile_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_ENV_EFFECTIVE_PRECEDENCE ||
         kind == SG_EFFECT_COMMAND_ENV_EFFECTIVE_PRECEDENCE_IN_SET;
}

static bool env_profile_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_ENV_PRECEDENCE ||
         effective_env_profile_kind(kind);
}

static bool executable_environment_roots_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_EXECUTABLE_REQUEST_IN_ENV_TREE ||
         kind == SG_EFFECT_COMMAND_EXECUTABLE_REQUEST_IN_ENV_PATH_LIST ||
         kind == SG_EFFECT_COMMAND_EXECUTABLE_REQUEST_IS_ENV_PATH;
}

static bool helper_workspace_tail_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_HELPER_FILE_TAIL_IN_ENV_PATH_LIST ||
         kind == SG_EFFECT_COMMAND_HELPER_FILE_TAIL_OUTSIDE_ENV_PATH_LIST;
}

static bool helper_workspace_executable_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_HELPER_EXECUTABLE_IN_ENV_PATH_LIST ||
         kind == SG_EFFECT_COMMAND_HELPER_EXECUTABLE_IS_ENV_PATH;
}

static bool helper_workspace_selector_kind(sg_effect_kind_t kind) {
  return helper_workspace_tail_kind(kind) ||
         helper_workspace_executable_kind(kind);
}

static bool env_workspace_tail_kind(sg_effect_kind_t kind) {
  return helper_workspace_selector_kind(kind) ||
         kind == SG_EFFECT_COMMAND_FILE_TAIL_IN_ENV_TREE ||
         kind == SG_EFFECT_COMMAND_FILE_TAIL_IN_ENV_PATH_LIST ||
         kind == SG_EFFECT_COMMAND_FILE_TAIL_OUTSIDE_ENV_PATH_LIST ||
         kind == SG_EFFECT_COMMAND_FILE_TAIL_IS_ENV_PATH;
}

static bool env_workspace_operand_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_FILE_IN_ENV_TREE ||
         kind == SG_EFFECT_COMMAND_FILE_IN_ENV_PATH_LIST ||
         kind == SG_EFFECT_COMMAND_FILE_OUTSIDE_ENV_PATH_LIST ||
         kind == SG_EFFECT_COMMAND_FILE_IS_ENV_PATH;
}

static bool protected_workspace_path_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_FILE_OUTSIDE_ENV_PATH_LIST ||
         kind == SG_EFFECT_COMMAND_STDIN_FILE_OUTSIDE_ENV_PATH_LIST ||
         kind == SG_EFFECT_COMMAND_OUTPUT_FILE_OUTSIDE_ENV_PATH_LIST;
}

static bool env_workspace_input_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_STDIN_FILE_IN_ENV_TREE ||
         kind == SG_EFFECT_COMMAND_STDIN_FILE_IN_ENV_PATH_LIST ||
         kind == SG_EFFECT_COMMAND_STDIN_FILE_OUTSIDE_ENV_PATH_LIST ||
         kind == SG_EFFECT_COMMAND_STDIN_FILE_IS_ENV_PATH;
}

static bool env_workspace_output_mode_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_OUTPUT_APPEND_IN_ENV_PATH_LIST ||
         kind == SG_EFFECT_COMMAND_OUTPUT_FILE_MODE_IN_ENV_PATH_LIST;
}

static bool env_workspace_output_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_OUTPUT_FILE_IN_ENV_TREE ||
         kind == SG_EFFECT_COMMAND_OUTPUT_FILE_IN_ENV_PATH_LIST ||
         kind == SG_EFFECT_COMMAND_OUTPUT_FILE_IS_ENV_PATH ||
         kind == SG_EFFECT_COMMAND_OUTPUT_FILE_OUTSIDE_ENV_PATH_LIST ||
         env_workspace_output_mode_kind(kind);
}

static bool env_workspace_cwd_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_CWD_IN_ENV_TREE ||
         kind == SG_EFFECT_COMMAND_CWD_IN_ENV_PATH_LIST;
}

static bool env_workspace_auxiliary_list_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_AUX_FD_FILES_IN_ENV_PATH_LIST ||
         kind == SG_EFFECT_AUX_FD_FILES_OUTSIDE_ENV_PATH_LIST;
}

static bool env_workspace_kind(sg_effect_kind_t kind) {
  return env_workspace_cwd_kind(kind) ||
         executable_environment_roots_kind(kind) ||
         env_workspace_operand_kind(kind) || env_workspace_output_kind(kind) ||
         env_workspace_input_kind(kind) || env_workspace_tail_kind(kind) ||
         env_workspace_auxiliary_list_kind(kind) ||
         kind == SG_EFFECT_COMMAND_AUX_FILE_IS_ENV_PATH;
}

static bool cwd_env_path_list_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_ENV_PATH_LIST_IN_CWD_TREE ||
         kind == SG_EFFECT_COMMAND_ENV_WORKSPACE_PATH_LIST;
}

static bool env_path_list_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_ENV_PATH_LIST_IN_TREE ||
         kind == SG_EFFECT_COMMAND_ENV_PATH_LIST_IN_TREES ||
         cwd_env_path_list_kind(kind);
}

static bool exact_env_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_ENV_EFFECTIVE_LITERAL ||
         effective_env_profile_kind(kind) || env_path_list_kind(kind) ||
         env_workspace_kind(kind);
}

static bool env_absence_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_ENV_ABSENT ||
         kind == SG_EFFECT_EXPORT_REPORT_ENV_ABSENT;
}

static bool unary_env_kind(sg_effect_kind_t kind) {
  return env_literal_kind(kind) || env_absence_kind(kind) ||
         effective_env_profile_kind(kind) || env_path_list_kind(kind) ||
         env_workspace_kind(kind);
}

static bool umask_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_UMASK || kind == SG_EFFECT_FILE_SETUP_UMASK;
}

static bool file_tree_requirement_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_FILE_IN_TREE ||
         kind == SG_EFFECT_COMMAND_FILE_IN_CWD_TREE ||
         kind == SG_EFFECT_COMMAND_CWD_IN_OPERAND_TREE ||
         kind == SG_EFFECT_COMMAND_DESCRIPTOR_FILE_IN_OPERAND_TREE;
}

static bool operand_file_binding_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_STDIN_FILE_IS_OPERAND ||
         kind == SG_EFFECT_COMMAND_OUTPUT_FILE_IS_OPERAND ||
         kind == SG_EFFECT_AUX_FD_FILE_IS_OPERAND;
}

static bool file_requirement_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_FILE_IS || operand_file_binding_kind(kind) ||
         env_workspace_operand_kind(kind) || file_tree_requirement_kind(kind);
}

static bool authored_path_effect_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_REQUEST_BODY_FILE ||
         kind == SG_EFFECT_PERMISSION_TARGET;
}

static bool file_operand_kind(sg_effect_kind_t kind) {
  return authored_path_effect_kind(kind) ||
         kind == SG_EFFECT_COMMAND_FILE_OPERAND || file_requirement_kind(kind);
}

static bool destination_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_DESTINATION_IS;
}

static bool helper_protected_origin_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_HELPER_NO_PROTECTED_PARAMETER ||
         kind == SG_EFFECT_COMMAND_HELPER_DATA_TAIL_NO_PROTECTED_PARAMETER;
}

static bool helper_literal_origin_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_HELPER_ARG_SOURCE_LITERAL ||
         kind == SG_EFFECT_COMMAND_HELPER_ARG_TAIL_SOURCE_LITERAL;
}

static bool helper_tail_origin_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_HELPER_DATA_TAIL_NO_PROTECTED_PARAMETER ||
         kind == SG_EFFECT_COMMAND_HELPER_ARG_TAIL_SOURCE_LITERAL;
}

static bool helper_origin_kind(sg_effect_kind_t kind) {
  return helper_protected_origin_kind(kind) || helper_literal_origin_kind(kind);
}

static bool protected_parameter_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_ARG_NO_PROTECTED_PARAMETER ||
         kind == SG_EFFECT_COMMAND_ARG_TAIL_NO_PROTECTED_PARAMETER ||
         helper_protected_origin_kind(kind);
}

static bool literal_source_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_ARG_SOURCE_LITERAL ||
         kind == SG_EFFECT_COMMAND_ARG_TAIL_SOURCE_LITERAL ||
         helper_literal_origin_kind(kind);
}

static bool source_tail_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_ARG_TAIL_SOURCE_LITERAL ||
         kind == SG_EFFECT_COMMAND_ARG_TAIL_NO_PROTECTED_PARAMETER;
}

static bool setting_set_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_LAST_SETTING_IN_SET ||
         kind == SG_EFFECT_COMMAND_LAST_OPTION_IN_SET ||
         kind == SG_EFFECT_COMMAND_LAST_SHORT_OPTION_IN_SET;
}

static bool declared_setting_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_LAST_SETTING_IS ||
         kind == SG_EFFECT_COMMAND_LAST_MARKER_IS ||
         kind == SG_EFFECT_COMMAND_LAST_OPTION_VALUE_IS ||
         setting_set_kind(kind) || kind == SG_EFFECT_COMMAND_MARKER_ABSENT ||
         kind == SG_EFFECT_COMMAND_LAST_OPTION_DECIMAL_RANGE;
}

static bool mixed_named_option_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_LAST_OPTION_IN_SET ||
         kind == SG_EFFECT_COMMAND_LAST_OPTION_DECIMAL_RANGE;
}

static bool setting_env_default_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_ENV_PRECEDENCE_DEFAULT ||
         kind == SG_EFFECT_COMMAND_ENV_PRECEDENCE_KEEP_EMPTY_DEFAULT;
}

static bool setting_env_keeps_empty(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_ENV_PRECEDENCE_KEEP_EMPTY ||
         kind == SG_EFFECT_COMMAND_ENV_PRECEDENCE_KEEP_EMPTY_DEFAULT;
}

static bool setting_env_fallback_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_ENV_PRECEDENCE ||
         setting_env_default_kind(kind) || setting_env_keeps_empty(kind);
}

/* A helper grammar can project the same setting as a direct invocation
 * after its own policy admits the helper. */
static bool helper_last_setting_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_HELPER_LAST_MARKER_IS ||
         kind == SG_EFFECT_COMMAND_HELPER_LAST_OPTION_IN_SET ||
         kind == SG_EFFECT_COMMAND_HELPER_LAST_OPTION_DECIMAL_RANGE;
}

static SHELL_NONNULL(1) bool layered_setting_rule(
    const sg_effect_rule_t *rule) {
  return rule->action == SG_EFFECT_REQUIRE_SETTING_WITH_ENV_FALLBACK ||
         (rule->action == SG_EFFECT_DENY_IF &&
          (declared_setting_kind(rule->first.kind) ||
           helper_last_setting_kind(rule->first.kind)) &&
          setting_env_fallback_kind(rule->second.kind));
}

static bool source_field_tail_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_SOURCE_TAIL_FIELDS ||
         kind == SG_EFFECT_COMMAND_EACH_SOURCE_WORD_FIELDS ||
         kind == SG_EFFECT_COMMAND_SOURCE_TAIL_NO_GLOB_FALLBACK;
}

static bool source_field_bounds(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_WORD_FIELDS || source_field_tail_kind(kind);
}

static bool helper_root_target_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_HELPER_TARGET_BELOW_ROOT ||
         kind == SG_EFFECT_COMMAND_HELPER_TARGET_TAIL_BELOW_ROOT;
}

static bool helper_path_pair_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_HELPER_SIBLING_FILES ||
         helper_root_target_kind(kind);
}

static bool helper_file_root_union(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_HELPER_FILE_TAIL_IN_TREES ||
         kind == SG_EFFECT_COMMAND_HELPER_FILE_TAIL_OUTSIDE_TREES;
}

static bool helper_file_tail_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_HELPER_FILE_TAIL_IN_TREE ||
         helper_file_root_union(kind);
}

static bool helper_file_tree_kind(sg_effect_kind_t kind) {
  return helper_file_tail_kind(kind) || helper_workspace_tail_kind(kind) ||
         kind == SG_EFFECT_COMMAND_HELPER_FILE_IN_TREE;
}

static bool helper_path_kind(sg_effect_kind_t kind) {
  return helper_file_tree_kind(kind) || helper_path_pair_kind(kind);
}

static bool helper_field_cardinality(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_HELPER_SOURCE_TAIL_FIELDS ||
         kind == SG_EFFECT_COMMAND_HELPER_EACH_SOURCE_WORD_FIELDS;
}

static bool helper_glob_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_HELPER_TAIL_NO_GLOB_FALLBACK ||
         helper_field_cardinality(kind);
}

static bool helper_typed_value_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_HELPER_DECIMAL_IN_RANGE ||
         kind == SG_EFFECT_COMMAND_HELPER_OCTAL_MODE_MASK ||
         kind == SG_EFFECT_COMMAND_HELPER_DESTINATION_IS;
}

static bool helper_proof_only_kind(sg_effect_kind_t kind) {
  return helper_file_tree_kind(kind) || helper_protected_origin_kind(kind) ||
         helper_literal_origin_kind(kind) || helper_glob_kind(kind) ||
         helper_typed_value_kind(kind) ||
         kind == SG_EFFECT_COMMAND_HELPER_WRAPPER_DESCRIPTOR_ROUTES ||
         kind == SG_EFFECT_COMMAND_HELPER_WRAPPER_STDIO_FILE_IN_TREE ||
         kind == SG_EFFECT_COMMAND_HELPER_WRAPPER_AUX_LACKS_FILE_IN_TREE ||
         kind == SG_EFFECT_COMMAND_HELPER_DATA_TAIL_NO_PREFIX ||
         kind == SG_EFFECT_COMMAND_HELPER_ARG_IN_MARKED_TAIL;
}

static bool helper_executable_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_HELPER_EXECUTABLE_IN_TREE ||
         kind == SG_EFFECT_COMMAND_HELPER_EXECUTABLE_IS ||
         helper_workspace_executable_kind(kind);
}

static bool command_byte_key_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_KEY || kind == SG_EFFECT_COMMAND_HELPER_KEY;
}

static bool helper_argument_kind(sg_effect_kind_t kind) {
  return helper_path_kind(kind) || helper_origin_kind(kind) ||
         kind == SG_EFFECT_COMMAND_HELPER_WRAPPER_DESCRIPTOR_ROUTES ||
         kind == SG_EFFECT_COMMAND_HELPER_WRAPPER_STDIO_FILE_IN_TREE ||
         kind == SG_EFFECT_COMMAND_HELPER_WRAPPER_AUX_LACKS_FILE_IN_TREE ||
         helper_glob_kind(kind) ||
         kind == SG_EFFECT_COMMAND_HELPER_ARG_IN_MARKED_TAIL ||
         kind == SG_EFFECT_COMMAND_HELPER_DATA_TAIL_NO_PREFIX ||
         helper_executable_kind(kind) || helper_typed_value_kind(kind) ||
         helper_last_setting_kind(kind);
}

static bool path_tail_fixed_root_union(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_PATH_TAIL_IN_TREES ||
         kind == SG_EFFECT_COMMAND_PATH_TAIL_OUTSIDE_TREES;
}

static bool scoped_path_tail_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_PATH_TAIL_IN_TREE ||
         path_tail_fixed_root_union(kind) ||
         kind == SG_EFFECT_COMMAND_PATH_TAIL_IN_CWD_TREE;
}

static bool lexical_tail_window_kind(sg_effect_kind_t kind) {
  return scoped_path_tail_kind(kind) ||
         kind == SG_EFFECT_PERMISSION_TARGET_TAIL ||
         kind == SG_EFFECT_BACKGROUND_DECLARED_FILE_TAIL_IN_SCOPE ||
         kind == SG_EFFECT_COMMAND_FILE_TAIL || env_workspace_tail_kind(kind);
}

static bool marked_data_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_ARG_TAIL_AFTER_MARKER ||
         kind == SG_EFFECT_COMMAND_ARG_IN_MARKED_TAIL;
}

static bool argv_property_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_ARG_IS_DATA ||
         kind == SG_EFFECT_COMMAND_ARG_TAIL_IS_DATA || marked_data_kind(kind) ||
         kind == SG_EFFECT_COMMAND_ARG_TAIL_NO_PREFIX ||
         literal_source_kind(kind) || kind == SG_EFFECT_COMMAND_ARGV_TAIL ||
         (helper_argument_kind(kind) &&
          !helper_workspace_selector_kind(kind)) ||
         declared_setting_kind(kind) || scoped_path_tail_kind(kind) ||
         protected_parameter_kind(kind) || source_field_bounds(kind) ||
         kind == SG_EFFECT_COMMAND_DECIMAL_IN_RANGE ||
         kind == SG_EFFECT_COMMAND_OCTAL_MODE_MASK;
}

static bool numeric_argv_bounds(sg_effect_kind_t kind) {
  return source_field_bounds(kind) || helper_field_cardinality(kind) ||
         kind == SG_EFFECT_COMMAND_DECIMAL_IN_RANGE ||
         kind == SG_EFFECT_COMMAND_HELPER_DECIMAL_IN_RANGE ||
         kind == SG_EFFECT_COMMAND_LAST_OPTION_DECIMAL_RANGE ||
         kind == SG_EFFECT_COMMAND_HELPER_LAST_OPTION_DECIMAL_RANGE ||
         kind == SG_EFFECT_COMMAND_OCTAL_MODE_MASK ||
         kind == SG_EFFECT_COMMAND_HELPER_OCTAL_MODE_MASK;
}

static bool operand_kind(sg_effect_kind_t kind) {
  return file_operand_kind(kind) || destination_kind(kind) ||
         kind == SG_EFFECT_COMMAND_KEY ||
         kind == SG_EFFECT_COMMAND_HELPER_KEY ||
         kind == SG_EFFECT_COMMAND_FILE_TAIL ||
         kind == SG_EFFECT_BACKGROUND_DECLARED_FILE_TAIL_IN_SCOPE ||
         kind == SG_EFFECT_PERMISSION_TARGET_TAIL ||
         env_workspace_tail_kind(kind) || argv_property_kind(kind);
}

static bool pipe_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_PIPE || kind == SG_EFFECT_PIPE_STDOUT_TO_STDIN ||
         kind == SG_EFFECT_PIPE_STDERR_TO_STDIN;
}

static bool cwd_tree_union_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_CWD_IN_TREES || kind == SG_EFFECT_CWD_OUTSIDE_TREES;
}

static bool cwd_tree_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_CWD_IN_TREE || kind == SG_EFFECT_CWD_OUTSIDE_TREE ||
         cwd_tree_union_kind(kind);
}

static bool cwd_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_CWD_IS || kind == SG_EFFECT_CWD_IS_NOT ||
         cwd_tree_kind(kind);
}

static bool auxiliary_file_count_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_AUX_FD_FILE_COUNT ||
         kind == SG_EFFECT_AUX_FD_DISTINCT_FILE_COUNT;
}

static bool launch_file_requirement_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_AUX_FD_FILES_IN_TREE ||
         auxiliary_file_count_kind(kind);
}

static bool launch_file_tree_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_AUX_FD_HAS_FILE_IN_TREE ||
         kind == SG_EFFECT_AUX_FD_LACKS_FILE_IN_TREE ||
         kind == SG_EFFECT_AUX_FD_FILE_SLOT ||
         launch_file_requirement_kind(kind);
}

static bool launch_file_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_AUX_FD_HAS_FILE ||
         kind == SG_EFFECT_AUX_FD_LACKS_FILE || launch_file_tree_kind(kind);
}

uint8_t sg_effect_launch_captures(const sg_effect_plan_t *plan) {
  return plan ? plan->launch_captures : 0;
}

static bool stdin_requirement_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_STDIN_EXPLICIT ||
         kind == SG_EFFECT_COMMAND_STDIN_ROUTES ||
         kind == SG_EFFECT_COMMAND_STDIN_FILE_IN_TREE_OR_ROUTES ||
         kind == SG_EFFECT_COMMAND_STDIN_PIPE_FROM ||
         kind == SG_EFFECT_COMMAND_STDIN_FILE_IN_CWD_TREE ||
         kind == SG_EFFECT_COMMAND_STDIN_FILE_IN_TREE;
}

/* These properties are checked on simple command occurrences. Use the
 * same reached-invocation census; the descriptor/CWD facts stay owned
 * by Shellsplit's dependency projection. */
static shell_flow_soft_limit_resource_t
soft_limit_resource(sg_effect_kind_t kind) {
  switch (kind) {
  case SG_EFFECT_COMMAND_CPU_SOFT_LIMIT:
    return SHELL_FLOW_SOFT_LIMIT_CPU;
  case SG_EFFECT_COMMAND_NOFILE_SOFT_LIMIT:
    return SHELL_FLOW_SOFT_LIMIT_NOFILE;
  case SG_EFFECT_COMMAND_NPROC_SOFT_LIMIT:
    return SHELL_FLOW_SOFT_LIMIT_NPROC;
  case SG_EFFECT_COMMAND_FSIZE_SOFT_LIMIT:
    return SHELL_FLOW_SOFT_LIMIT_FSIZE;
  case SG_EFFECT_COMMAND_MEMLOCK_SOFT_LIMIT:
    return SHELL_FLOW_SOFT_LIMIT_MEMLOCK;
  case SG_EFFECT_COMMAND_MSGQUEUE_SOFT_LIMIT:
    return SHELL_FLOW_SOFT_LIMIT_MSGQUEUE;
  case SG_EFFECT_COMMAND_SIGPENDING_SOFT_LIMIT:
    return SHELL_FLOW_SOFT_LIMIT_SIGPENDING;
  case SG_EFFECT_COMMAND_RTPRIO_SOFT_LIMIT:
    return SHELL_FLOW_SOFT_LIMIT_RTPRIO;
  case SG_EFFECT_COMMAND_RTTIME_SOFT_LIMIT:
    return SHELL_FLOW_SOFT_LIMIT_RTTIME;
  case SG_EFFECT_COMMAND_NICE_SOFT_LIMIT:
    return SHELL_FLOW_SOFT_LIMIT_NICE;
  case SG_EFFECT_COMMAND_CORE_SOFT_LIMIT:
    return SHELL_FLOW_SOFT_LIMIT_CORE;
  case SG_EFFECT_COMMAND_DATA_SOFT_LIMIT:
    return SHELL_FLOW_SOFT_LIMIT_DATA;
  case SG_EFFECT_COMMAND_STACK_SOFT_LIMIT:
    return SHELL_FLOW_SOFT_LIMIT_STACK;
  case SG_EFFECT_COMMAND_AS_SOFT_LIMIT:
    return SHELL_FLOW_SOFT_LIMIT_AS;
  default:
    return SHELL_FLOW_SOFT_LIMIT_COUNT;
  }
}

static bool soft_limit_kind(sg_effect_kind_t kind) {
  return soft_limit_resource(kind) != SHELL_FLOW_SOFT_LIMIT_COUNT;
}

static shell_flow_soft_limit_resource_t
setup_limit_resource(sg_effect_kind_t kind) {
  switch (kind) {
  case SG_EFFECT_FILE_SETUP_FSIZE_SOFT_LIMIT:
    return SHELL_FLOW_SOFT_LIMIT_FSIZE;
  case SG_EFFECT_FILE_SETUP_NOFILE_SOFT_LIMIT:
    return SHELL_FLOW_SOFT_LIMIT_NOFILE;
  default:
    return SHELL_FLOW_SOFT_LIMIT_COUNT;
  }
}

static bool setup_limit_kind(sg_effect_kind_t kind) {
  return setup_limit_resource(kind) != SHELL_FLOW_SOFT_LIMIT_COUNT;
}

static bool executable_path_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_EXECUTABLE_REQUEST_IN_TREE ||
         kind == SG_EFFECT_COMMAND_EXPLICIT_EXECUTABLE_PATH_IN_TREE ||
         kind == SG_EFFECT_COMMAND_EXPLICIT_EXECUTABLE_PATH_IS ||
         kind == SG_EFFECT_COMMAND_EXPLICIT_EXECUTABLE_PATH_IN_TREES;
}

static bool launch_cwd_file_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_STDIN_FILE_IN_CWD_TREE ||
         kind == SG_EFFECT_COMMAND_OUTPUT_FILE_IN_CWD_TREE;
}

static bool launch_output_append_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_OUTPUT_APPEND ||
         kind == SG_EFFECT_COMMAND_OUTPUT_APPEND_IN_TREE;
}

static bool launch_output_mode_tree_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_OUTPUT_APPEND_IN_TREE ||
         kind == SG_EFFECT_COMMAND_OUTPUT_FILE_MODE_IN_TREE ||
         kind == SG_EFFECT_COMMAND_OUTPUT_FILE_MODE_IN_TREE_OR_ROUTES;
}

static bool launch_output_file_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_OUTPUT_FILE_IN_TREE ||
         kind == SG_EFFECT_COMMAND_OUTPUT_FILE_IN_CWD_TREE ||
         launch_output_append_kind(kind) ||
         launch_output_mode_tree_kind(kind) ||
         kind == SG_EFFECT_COMMAND_OUTPUT_ROUTES;
}

static bool launch_route_class_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_STDIN_EXPLICIT ||
         kind == SG_EFFECT_COMMAND_STDIN_ROUTES ||
         kind == SG_EFFECT_COMMAND_STDIN_FILE_IN_TREE_OR_ROUTES ||
         kind == SG_EFFECT_COMMAND_OUTPUT_ROUTES;
}

static bool launch_input_binding_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_STDIN_FILE_IN_TREE ||
         kind == SG_EFFECT_COMMAND_STDIN_FILE_IN_CWD_TREE;
}

static bool launch_output_binding_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_OUTPUT_FILE_IN_TREE ||
         kind == SG_EFFECT_COMMAND_OUTPUT_FILE_IN_CWD_TREE;
}

static bool auxiliary_route_binding_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_AUX_FILE_IN_TREE;
}

static bool metadata_launch_binding_kind(sg_effect_kind_t kind) {
  return launch_input_binding_kind(kind) || launch_output_binding_kind(kind) ||
         auxiliary_route_binding_kind(kind);
}

static bool route_binding_kind(sg_effect_kind_t kind) {
  return launch_input_binding_kind(kind) || launch_output_binding_kind(kind) ||
         auxiliary_route_binding_kind(kind);
}

static SHELL_NONNULL(1) bool lexical_route_role(
    const sg_effect_clause_t *clause) {
  return route_binding_kind(clause->kind) ||
         (clause->kind == SG_EFFECT_COMMAND_FILE_OPERAND && !clause->path);
}

static SHELL_NONNULL(1) bool open_verifier_role(
    const sg_effect_clause_t *clause) {
  return lexical_route_role(clause) ||
         clause->kind == SG_EFFECT_COMMAND_FILE_TAIL;
}

static bool auxiliary_disjoint_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_AUX_FD_STDIO_FILES_DISTINCT ||
         kind == SG_EFFECT_AUX_FD_PEER_FILES_DISTINCT ||
         kind == SG_EFFECT_AUX_FD_FILES_PAIRWISE_DISTINCT;
}

static bool stdio_file_disjoint_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_STDIN_OUTPUT_FILES_DISTINCT ||
         kind == SG_EFFECT_COMMAND_STDOUT_STDERR_FILES_DISTINCT;
}

/* Captured opens tie lexical paths to the invocation's own setup.
 * Scoped bindings can exploit that tie, while inherited opens remain
 * independently anchored. The rule's primary binding capture is separate. */
static SHELL_NONNULL(1) uint8_t
    launch_scope_open_captures(const sg_effect_clause_t *clause) {
  sg_effect_kind_t kind = clause->kind;
  if (kind == SG_EFFECT_COMMAND_HELPER_WRAPPER_STDIO_FILE_IN_TREE &&
      clause->scope_path_at_command_cwd)
    return clause->wrapper_route_descriptor ? SG_CAPTURE_OUTPUT_OPENS
                                            : SG_CAPTURE_INPUT_OPENS;
  if (kind == SG_EFFECT_COMMAND_STDIN_FILE_IS_OPERAND)
    return SG_CAPTURE_INPUT_OPENS;
  if (kind == SG_EFFECT_COMMAND_OUTPUT_FILE_IS_OPERAND)
    return SG_CAPTURE_OUTPUT_OPENS;
  if (kind == SG_EFFECT_AUX_FD_FILE_IS_OPERAND)
    return SG_CAPTURE_INPUT_OPENS | SG_CAPTURE_OUTPUT_OPENS;
  if (kind == SG_EFFECT_COMMAND_DESCRIPTOR_FILE_IN_OPERAND_TREE)
    return clause->workspace_descriptor >= SHELL_DEP_LAUNCH_FD_FIRST
               ? SG_CAPTURE_INPUT_OPENS | SG_CAPTURE_OUTPUT_OPENS
           : clause->workspace_descriptor ? SG_CAPTURE_OUTPUT_OPENS
                                          : SG_CAPTURE_INPUT_OPENS;
  if (kind == SG_EFFECT_COMMAND_STDIN_OUTPUT_FILES_DISTINCT)
    return SG_CAPTURE_INPUT_OPENS | SG_CAPTURE_OUTPUT_OPENS;
  if (kind == SG_EFFECT_COMMAND_STDOUT_STDERR_FILES_DISTINCT)
    return SG_CAPTURE_OUTPUT_OPENS;
  if (kind == SG_EFFECT_COMMAND_STDIN_FILE_IN_CWD_TREE ||
      ((kind == SG_EFFECT_COMMAND_STDIN_FILE_IN_TREE ||
        kind == SG_EFFECT_COMMAND_STDIN_FILE_IN_TREE_OR_ROUTES) &&
       clause->scope_path_at_command_cwd))
    return SG_CAPTURE_INPUT_OPENS;
  if (kind == SG_EFFECT_COMMAND_OUTPUT_FILE_IN_CWD_TREE ||
      (kind == SG_EFFECT_COMMAND_OUTPUT_FILE_IN_TREE &&
       clause->scope_path_at_command_cwd) ||
      (launch_output_mode_tree_kind(kind) &&
       (!clause->path || clause->scope_path_at_command_cwd)))
    return SG_CAPTURE_OUTPUT_OPENS;
  if (kind == SG_EFFECT_COMMAND_AUX_FILE_IN_TREE &&
      clause->scope_path_at_command_cwd)
    return SG_CAPTURE_INPUT_OPENS | SG_CAPTURE_OUTPUT_OPENS;
  return 0;
}

static SHELL_NONNULL(1) uint8_t
    rule_launch_scope_open_captures(const sg_effect_rule_t *rule) {
  if (rule->action == SG_EFFECT_REQUIRE_MATCHING_RELATIVE_FILE_OPERANDS) {
    if (launch_input_binding_kind(rule->second.kind))
      return SG_CAPTURE_INPUT_OPENS;
    if (launch_output_binding_kind(rule->second.kind))
      return SG_CAPTURE_OUTPUT_OPENS;
  }
  return launch_scope_open_captures(&rule->first) |
         launch_scope_open_captures(&rule->second);
}

static bool launch_disjoint_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_OUTPUTS_SEPARATE ||
         stdio_file_disjoint_kind(kind) || auxiliary_disjoint_kind(kind);
}

static bool launch_requirement_kind(sg_effect_kind_t kind) {
  return stdin_requirement_kind(kind) || launch_file_kind(kind) ||
         auxiliary_route_binding_kind(kind) || launch_disjoint_kind(kind) ||
         launch_output_file_kind(kind) || soft_limit_kind(kind) ||
         executable_path_kind(kind) || cwd_kind(kind);
}

static bool total_property(sg_effect_kind_t kind) {
  return launch_requirement_kind(kind) || kind == SG_EFFECT_ASYNC_COMMAND ||
         destination_kind(kind) || file_requirement_kind(kind) ||
         argv_property_kind(kind);
}

static bool node_kind(sg_effect_kind_t kind) {
  return operand_kind(kind) || total_property(kind) ||
         kind == SG_EFFECT_COMMAND;
}

static bool output_open_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_OUTPUT_OPEN ||
         kind == SG_EFFECT_OUTPUT_OPEN_NONAPPEND ||
         kind == SG_EFFECT_OUTPUT_OPEN_TRUNCATE;
}

static bool direct_open_scope_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_INPUT_OPEN || output_open_kind(kind);
}

static bool file_observation_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_FILE_PREDICATE_RESULT ||
         kind == SG_EFFECT_FILE_COMPARISON_RESULT;
}

static bool passive_pipeline_body_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_PIPE_CONDITIONAL_BODY ||
         kind == SG_EFFECT_PIPE_ARITHMETIC_BODY;
}

static bool prior_pipeline_role_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_PIPELINE_COMPLETION ||
         passive_pipeline_body_kind(kind);
}

static bool pipeline_member_pair_action(sg_effect_action_t action) {
  return action == SG_EFFECT_REQUIRE_PIPE_MEMBER_FAILURE_STATUS ||
         action == SG_EFFECT_DENY_IF_PIPE_MEMBER_FAILURE_MASKED ||
         action == SG_EFFECT_REQUIRE_PIPE_MEMBER_PHASE_WITNESS;
}

static bool pipeline_open_stage_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_PIPE_REDIRECT_STAGE ||
         kind == SG_EFFECT_PIPE_STAGE_OPEN;
}

static SHELL_NONNULL(1) bool pipeline_member_selector(
    const sg_effect_clause_t *clause) {
  return passive_pipeline_body_kind(clause->kind) ||
         pipeline_open_stage_kind(clause->kind) ||
         ((clause->kind == SG_EFFECT_COMMAND ||
           clause->kind == SG_EFFECT_COMMAND_ARGV_TAIL) &&
          clause->owner_policy);
}

static SHELL_NONNULL(1) bool pipeline_helper_selector(
    const sg_effect_clause_t *clause) {
  return clause->kind == SG_EFFECT_COMMAND_ARGV_TAIL ||
         (clause->kind == SG_EFFECT_COMMAND_PIPELINE_COMPLETION &&
          clause->operand_model);
}

static bool pipeline_completion_action(sg_effect_action_t action) {
  return action == SG_EFFECT_REQUIRE_PIPELINE_NORMAL_SUCCESS ||
         action == SG_EFFECT_DENY_IF_PIPELINE_NORMAL_FAILURE ||
         action == SG_EFFECT_REQUIRE_PIPELINE_NORMAL_FAILURE ||
         action == SG_EFFECT_DENY_IF_PIPELINE_NORMAL_SUCCESS;
}

static bool pipeline_setup_masking_action(sg_effect_action_t action) {
  return action == SG_EFFECT_REQUIRE_PIPE_SETUP_FAILURE_STATUS ||
         action == SG_EFFECT_DENY_IF_PIPE_SETUP_FAILURE_MASKED;
}

static uint8_t distinct_target_cap(sg_effect_action_t action) {
  switch (action) {
  case SG_EFFECT_REQUIRE_SINGLE_FILE_TARGET:
    return 1;
  case SG_EFFECT_REQUIRE_AT_MOST_TWO_FILE_TARGETS:
    return 2;
  case SG_EFFECT_REQUIRE_AT_MOST_THREE_FILE_TARGETS:
    return 3;
  default:
    return 0;
  }
}

static bool total_command_budget_action(sg_effect_action_t action) {
  return action == SG_EFFECT_REQUIRE_TOTAL_COMMAND_ATTEMPTS ||
         action == SG_EFFECT_DENY_IF_TOTAL_COMMAND_ATTEMPTS_EXCEED;
}

static bool proved_path_budget_action(sg_effect_action_t action) {
  return action == SG_EFFECT_DENY_IF_TOTAL_PATH_ATTEMPTS_EXCEED ||
         action == SG_EFFECT_DENY_IF_PATH_ATTEMPTS_PER_KEY_EXCEED ||
         action == SG_EFFECT_DENY_IF_DISTINCT_PATH_TARGETS_EXCEED;
}

static bool proved_command_key_budget_action(sg_effect_action_t action) {
  return action == SG_EFFECT_DENY_IF_COMMAND_KEY_ATTEMPTS_EXCEED ||
         action == SG_EFFECT_DENY_IF_DISTINCT_COMMAND_KEYS_EXCEED;
}

static bool explicit_distinct_key_cap(sg_effect_action_t action) {
  return action == SG_EFFECT_DENY_IF_DISTINCT_PATH_TARGETS_EXCEED ||
         action == SG_EFFECT_DENY_IF_DISTINCT_COMMAND_KEYS_EXCEED;
}

static bool total_budget_action(sg_effect_action_t action) {
  return action == SG_EFFECT_REQUIRE_TOTAL_PATH_ATTEMPTS ||
         action == SG_EFFECT_DENY_IF_TOTAL_PATH_ATTEMPTS_EXCEED ||
         total_command_budget_action(action);
}

static bool attempt_budget_action(sg_effect_action_t action) {
  return action == SG_EFFECT_REQUIRE_BOUNDED_ATTEMPTS ||
         action == SG_EFFECT_DENY_IF_PATH_ATTEMPTS_PER_KEY_EXCEED ||
         action == SG_EFFECT_DENY_IF_COMMAND_KEY_ATTEMPTS_EXCEED ||
         total_budget_action(action);
}

static bool open_budget_action(sg_effect_action_t action) {
  return attempt_budget_action(action) || distinct_target_cap(action) ||
         explicit_distinct_key_cap(action);
}

static bool pathname_budget_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_PATHNAME_OPEN_BUDGET ||
         kind == SG_EFFECT_PATHNAME_OPEN_BUDGET_IN_CWD_TREE;
}

static bool setup_path_selector_kind(sg_effect_kind_t kind) {
  return pathname_budget_kind(kind) || kind == SG_EFFECT_INPUT_OPEN ||
         output_open_kind(kind);
}

static SHELL_NONNULL(1) bool passive_pipeline_open_rule(
    const sg_effect_rule_t *rule) {
  return pipeline_setup_masking_action(rule->action) &&
         setup_path_selector_kind(rule->first.kind);
}

enum {
  OPEN_BUDGET_READ = 1u << SHELL_DEP_PATH_OPEN_READ,
  OPEN_BUDGET_WRITE =
      (1u << SHELL_DEP_PATH_OPEN_APPEND) | (1u << SHELL_DEP_PATH_OPEN_TRUNCATE),
  OPEN_BUDGET_RDWR = 1u << SHELL_DEP_PATH_OPEN_READ_WRITE,
  OPEN_BUDGET_MODES = OPEN_BUDGET_READ | OPEN_BUDGET_WRITE | OPEN_BUDGET_RDWR,
};

/* Capture only directions that can contribute to the installed selector.
 * Combined opens are still one original document when both are captured. */
static SHELL_NONNULL(1) uint8_t
    open_budget_captures(const sg_effect_clause_t *clause) {
  if (clause->kind == SG_EFFECT_INPUT_OPEN)
    return SG_CAPTURE_INPUT_OPENS;
  if (output_open_kind(clause->kind))
    return SG_CAPTURE_OUTPUT_OPENS;
  if (!pathname_budget_kind(clause->kind) &&
      !(pipeline_open_stage_kind(clause->kind) &&
        (clause->path || clause->path_open_modes ||
         clause->pipeline_open_descriptor_plus_one)))
    return 0;
  uint16_t modes =
      clause->path_open_modes ? clause->path_open_modes : OPEN_BUDGET_MODES;
  return ((modes & (OPEN_BUDGET_READ | OPEN_BUDGET_RDWR))
              ? SG_CAPTURE_INPUT_OPENS
              : 0u) |
         ((modes & (OPEN_BUDGET_WRITE | OPEN_BUDGET_RDWR))
              ? SG_CAPTURE_OUTPUT_OPENS
              : 0u);
}

static SHELL_NONNULL(1) bool auxiliary_access_role(
    const sg_effect_clause_t *clause, bool read) {
  unsigned modes = read ? OPEN_BUDGET_READ : OPEN_BUDGET_WRITE;
  return auxiliary_route_binding_kind(clause->kind) &&
         clause->auxiliary_open_modes &&
         !(clause->auxiliary_open_modes & ~(modes | OPEN_BUDGET_RDWR));
}

static SHELL_NONNULL(1) uint8_t
    setup_limit_captures(const sg_effect_clause_t *clause) {
  if (clause->kind == SG_EFFECT_FILE_SETUP_FSIZE_SOFT_LIMIT)
    return SG_CAPTURE_OUTPUT_OPENS;
  if (clause->kind != SG_EFFECT_FILE_SETUP_NOFILE_SOFT_LIMIT)
    return 0;
  uint8_t modes = clause->setup_path_open_modes;
  if (!modes)
    return SG_CAPTURE_INPUT_OPENS | SG_CAPTURE_OUTPUT_OPENS;
  return ((modes & (OPEN_BUDGET_READ | OPEN_BUDGET_RDWR))
              ? SG_CAPTURE_INPUT_OPENS
              : 0u) |
         ((modes & (OPEN_BUDGET_WRITE | OPEN_BUDGET_RDWR))
              ? SG_CAPTURE_OUTPUT_OPENS
              : 0u);
}

enum { NONPIPE_OUTPUT_COUNT = 4, NONPIPE_OUTPUT_ABSENT = NONPIPE_OUTPUT_COUNT };

static const sg_effect_kind_t nonpipe_output_kinds[NONPIPE_OUTPUT_COUNT] = {
    SG_EFFECT_STDERR_FILE_ROUTE,
    SG_EFFECT_STDERR_INHERITED_ROUTE,
    SG_EFFECT_STDOUT_FILE_ROUTE,
    SG_EFFECT_STDOUT_INHERITED_ROUTE,
};

static unsigned nonpipe_output_lane(sg_effect_kind_t kind) {
  switch (kind) {
  case SG_EFFECT_STDERR_FILE_ROUTE:
    return 0;
  case SG_EFFECT_STDERR_INHERITED_ROUTE:
    return 1;
  case SG_EFFECT_STDOUT_FILE_ROUTE:
    return 2;
  case SG_EFFECT_STDOUT_INHERITED_ROUTE:
    return 3;
  default:
    return NONPIPE_OUTPUT_ABSENT;
  }
}

static bool nonpipe_output_kind(sg_effect_kind_t kind) {
  return nonpipe_output_lane(kind) != NONPIPE_OUTPUT_ABSENT;
}

static bool graph_file_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_FILE_READ || kind == SG_EFFECT_INPUT_OPEN ||
         pathname_budget_kind(kind) || kind == SG_EFFECT_FILE_OUTPUT ||
         kind == SG_EFFECT_FILE_OUTPUT_NONAPPEND ||
         (nonpipe_output_kind(kind) && !(nonpipe_output_lane(kind) & 1u)) ||
         output_open_kind(kind);
}

static bool file_kind(sg_effect_kind_t kind) {
  return graph_file_kind(kind) || file_operand_kind(kind);
}

static bool setup_attribute_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_FILE_SETUP_UMASK || setup_limit_kind(kind);
}

static bool lexical_tree_union_mode(sg_effect_path_match_t mode) {
  return mode == SG_EFFECT_PATH_IN_TREES ||
         mode == SG_EFFECT_PATH_OUTSIDE_TREES;
}

static bool launch_tree_union_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_STDIN_FILE_IN_TREE ||
         kind == SG_EFFECT_COMMAND_OUTPUT_FILE_IN_TREE ||
         kind == SG_EFFECT_COMMAND_OUTPUT_FILE_MODE_IN_TREE ||
         kind == SG_EFFECT_COMMAND_STDIN_FILE_IN_TREE_OR_ROUTES ||
         kind == SG_EFFECT_COMMAND_OUTPUT_FILE_MODE_IN_TREE_OR_ROUTES ||
         kind == SG_EFFECT_COMMAND_HELPER_WRAPPER_STDIO_FILE_IN_TREE;
}

static sg_effect_path_match_t
scope_path_match(const sg_effect_clause_t *clause) {
  if (clause->kind == SG_EFFECT_AUX_FD_FILES_IN_TREE)
    return SG_EFFECT_PATH_OUTSIDE_TREE;
  if (clause->kind == SG_EFFECT_PATHNAME_OPEN_BUDGET_IN_CWD_TREE)
    return SG_EFFECT_PATH_IN_TREE;
  if (launch_tree_union_kind(clause->kind) && clause->launch_root_union)
    return SG_EFFECT_PATH_IN_TREES;
  if (setup_attribute_kind(clause->kind))
    return (sg_effect_path_match_t)clause->setup_file_path_match;
  if (clause->kind == SG_EFFECT_COMMAND_FILE_IN_TREE ||
      clause->kind == SG_EFFECT_COMMAND_PATH_TAIL_IN_TREE ||
      clause->kind == SG_EFFECT_COMMAND_STDIN_FILE_IN_TREE ||
      clause->kind == SG_EFFECT_COMMAND_STDIN_FILE_IN_TREE_OR_ROUTES ||
      launch_file_tree_kind(clause->kind) ||
      clause->kind == SG_EFFECT_COMMAND_OUTPUT_FILE_IN_TREE ||
      launch_output_mode_tree_kind(clause->kind) ||
      stdio_file_disjoint_kind(clause->kind) ||
      auxiliary_route_binding_kind(clause->kind))
    return SG_EFFECT_PATH_IN_TREE;
  return (graph_file_kind(clause->kind) ||
          clause->kind == SG_EFFECT_PERMISSION_TARGET_TAIL ||
          authored_path_effect_kind(clause->kind) ||
          clause->kind == SG_EFFECT_BACKGROUND_OPEN_IN_SCOPE ||
          clause->kind == SG_EFFECT_BACKGROUND_DECLARED_FILE_TAIL_IN_SCOPE ||
          pipeline_open_stage_kind(clause->kind))
             ? (sg_effect_path_match_t)clause->file_path_match
             : SG_EFFECT_PATH_EXACT;
}

/* Paths in the plan are lexical keys, not shell words or filesystem paths
 * to resolve at compile time. Keep parent components exactly as Shellsplit
 * does. */
static bool valid_path_suffix(const char *p, size_t n, size_t prefix,
                              bool tree_root) {
  for (size_t start = prefix, i = prefix; i <= n; ++i) {
    if (i != n && p[i] != '/')
      continue;
    if (i == start || (i == start + 1 && p[start] == '.') ||
        (tree_root && i == start + 2 && p[start] == '.' && p[start + 1] == '.'))
      return false;
    start = i + 1;
  }
  return true;
}

static bool valid_path_components(const char *p, size_t n, bool tree_root) {
  return n && n <= SG_EFFECT_MAX_PATH && p[0] == '/' && !memchr(p, 0, n) &&
         (n == 1 || valid_path_suffix(p, n, 1, tree_root));
}

static bool valid_path(const char *p, size_t n) {
  return valid_path_components(p, n, false);
}

static bool valid_relative_setup_path(const char *path, size_t len) {
  return path && len && len <= SG_EFFECT_MAX_PATH && path[0] != '/' &&
         !memchr(path, 0, len) &&
         ((len == 1 && path[0] == '.') ||
          valid_path_suffix(path, len, 0, true));
}

static SHELL_NONNULL(1) bool valid_setup_path_scope(
    const sg_effect_clause_t *clause) {
  sg_effect_path_match_t mode = scope_path_match(clause);
  unsigned allowed = clause->kind == SG_EFFECT_FILE_SETUP_NOFILE_SOFT_LIMIT
                         ? OPEN_BUDGET_MODES
                         : OPEN_BUDGET_WRITE | OPEN_BUDGET_RDWR;
  if (mode > SG_EFFECT_PATH_OUTSIDE_TREE ||
      (clause->setup_path_open_modes & ~allowed))
    return false;
  if (!clause->setup_path_at_open_cwd)
    return clause->path
               ? valid_path_components(clause->path, clause->path_length,
                                       mode != SG_EFFECT_PATH_EXACT)
               : !clause->path_length && mode == SG_EFFECT_PATH_EXACT;
  return valid_relative_setup_path(clause->path, clause->path_length);
}

static bool valid_operand_bytes(sg_effect_operand_bytes_t span) {
  return span.length ? span.data && span.length <= SG_EFFECT_MAX_OPERAND_TEXT &&
                           !memchr(span.data, 0, span.length)
                     : !span.data;
}

static bool equal_operand_bytes(sg_effect_operand_bytes_t a,
                                sg_effect_operand_bytes_t b) {
  return a.length == b.length &&
         (!a.length || !memcmp(a.data, b.data, a.length));
}

static SHELL_NONNULL(1) bool valid_operand_model(
    const sg_effect_operand_model_t *m) {
  return m->shape_policy && m->command.length && (m->from_end || m->argument) &&
         m->argument < SHELL_DEP_MAX_TOKENS &&
         valid_operand_bytes(m->command) &&
         valid_operand_bytes(m->file_prefix) &&
         valid_operand_bytes(m->no_file) &&
         valid_operand_bytes(m->unresolved_prefix) &&
         valid_operand_bytes(m->helper_window_marker) &&
         valid_operand_bytes(m->helper_second_path_prefix) &&
         valid_operand_bytes(m->helper_data_marker);
}

static bool env_name_byte(unsigned char c) {
  return c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

static bool valid_environment_name(const char *p, size_t n) {
  if (!p || !n || n > SG_EFFECT_MAX_OPERAND_TEXT ||
      !env_name_byte((unsigned char)p[0]))
    return false;
  for (size_t i = 1; i < n; ++i)
    if (!env_name_byte((unsigned char)p[i]) && (p[i] < '0' || p[i] > '9'))
      return false;
  return true;
}

/* Installation accepts the untrusted declaration. In a retained plan, the
 * same splitter can extract its spans without allocating or copying text. */
static SHELL_NONNULL(1, 3) size_t
    split_env_profile(const char *spec, size_t length,
                      sg_effect_operand_bytes_t *names) {
  size_t count = 0;
  const char *end = spec + length, *part = spec;
  do {
    if (count == ENV_PREFIX_WIDTH)
      return 0;
    const char *separator = memchr(part, ':', (size_t)(end - part));
    const char *stop = separator ? separator : end;
    names[count++] = (sg_effect_operand_bytes_t){part, (size_t)(stop - part)};
    if (!separator)
      return count;
    part = separator + 1;
  } while (true);
}

static bool valid_env_profile(const char *spec, size_t length) {
  if (!spec || !length ||
      length > ENV_PREFIX_WIDTH * (SG_EFFECT_MAX_OPERAND_TEXT + 1u) - 1u)
    return false;
  sg_effect_operand_bytes_t names[ENV_PREFIX_WIDTH];
  size_t count = split_env_profile(spec, length, names);
  if (!count)
    return false;
  for (size_t i = 0; i < count; ++i) {
    if (!valid_environment_name(names[i].data, names[i].length))
      return false;
    for (size_t j = 0; j < i; ++j)
      if (names[i].length == names[j].length &&
          !memcmp(names[i].data, names[j].data, names[i].length))
        return false;
  }
  return true;
}

enum { EFFECT_PATH_ROOT_LIMIT = 8 };

static SHELL_NONNULL(1) bool valid_anchored_path_root_frames(const char *text,
                                                             size_t length,
                                                             bool relative) {
  shell_netstring_iter_t iter;
  shell_netstring_iter_init(&iter, (const unsigned char *)text, length);
  unsigned count = 0;
  for (;;) {
    shell_netstring_view_t field;
    shell_netstring_status_t status = shell_netstring_iter_next(&iter, &field);
    if (status == SHELL_NETSTRING_DONE)
      return count != 0;
    if (status != SHELL_NETSTRING_OK || ++count > EFFECT_PATH_ROOT_LIMIT ||
        !field.payload_length)
      return false;
    const char *path = (const char *)field.payload;
    if (relative ? !valid_relative_setup_path(path, field.payload_length)
                 : !valid_path_components(path, field.payload_length, true))
      return false;
  }
}

static SHELL_NONNULL(1) bool valid_path_root_frames(const char *text,
                                                    size_t length) {
  return valid_anchored_path_root_frames(text, length, false);
}

static SHELL_NONNULL(1) bool background_file_scope_kind(
    const sg_effect_clause_t *clause) {
  return clause->kind == SG_EFFECT_BACKGROUND_OPEN_IN_SCOPE ||
         clause->kind == SG_EFFECT_BACKGROUND_DECLARED_FILE_TAIL_IN_SCOPE;
}

/* An anchored union uses only relative members; an unanchored union
 * uses only absolute members. Do not mix directory contracts. */
static SHELL_NONNULL(1) bool valid_background_file_scope(
    const sg_effect_clause_t *clause) {
  sg_effect_path_match_t mode = scope_path_match(clause);
  if (!clause->path)
    return false;
  if (mode == SG_EFFECT_PATH_IN_TREES || mode == SG_EFFECT_PATH_OUTSIDE_TREES)
    return valid_anchored_path_root_frames(clause->path, clause->path_length,
                                           clause->scope_path_at_command_cwd);
  return mode <= SG_EFFECT_PATH_OUTSIDE_TREE &&
         (clause->scope_path_at_command_cwd
              ? valid_relative_setup_path(clause->path, clause->path_length)
              : valid_path_components(clause->path, clause->path_length,
                                      mode != SG_EFFECT_PATH_EXACT));
}

/* Installation rejects NULL, malformed names, embedded NULs and
 * assignments whose name or value exceeds the operand bound. */
static bool valid_env_assignment(const char *p, size_t n) {
  if (!p || !n || n > 2u * SG_EFFECT_MAX_OPERAND_TEXT + 1u || memchr(p, 0, n))
    return false;
  const char *equals = memchr(p, '=', n);
  return equals && valid_environment_name(p, (size_t)(equals - p)) &&
         n - (size_t)(equals + 1 - p) <= SG_EFFECT_MAX_OPERAND_TEXT;
}

static SHELL_NONNULL(1) bool plain_file_model(
    const sg_effect_operand_model_t *model) {
  return !model->from_end && !model->file_prefix.length &&
         !model->operand_prefix.length && !model->no_file.length &&
         !model->unresolved_prefix.length && !model->source_spelling.length &&
         !model->literal_fallback.length;
}

enum { EFFECT_SETTING_SET_LIMIT = 8 };

static bool valid_setting_set_with_empty(sg_effect_operand_bytes_t frames,
                                         bool accepts_empty) {
  if (!frames.data || !frames.length ||
      frames.length >
          EFFECT_SETTING_SET_LIMIT * (SG_EFFECT_MAX_OPERAND_TEXT + 5u))
    return false;
  shell_netstring_iter_t iter;
  shell_netstring_iter_init(&iter, (const unsigned char *)frames.data,
                            frames.length);
  unsigned count = 0;
  for (;;) {
    shell_netstring_view_t field;
    shell_netstring_status_t status = shell_netstring_iter_next(&iter, &field);
    if (status == SHELL_NETSTRING_DONE)
      return count != 0;
    if (status != SHELL_NETSTRING_OK || ++count > EFFECT_SETTING_SET_LIMIT ||
        (!accepts_empty && !field.payload_length) ||
        field.payload_length > SG_EFFECT_MAX_OPERAND_TEXT ||
        memchr(field.payload, 0, field.payload_length))
      return false;
  }
}

static bool valid_setting_set(sg_effect_operand_bytes_t frames) {
  return valid_setting_set_with_empty(frames, false);
}

/* The first '=' separates names from a literal or a framed value set. */
enum {
  PIPE_ENV_CLASS_LIMIT = 4,
  PIPE_ENV_VALUE_LIMIT = 32,
  PIPE_ENV_PAIR_LIMIT = 8,
};

typedef struct {
  sg_effect_operand_bytes_t bytes;
  uint8_t class_id;
} pipe_env_value_t;

typedef struct {
  sg_effect_operand_bytes_t left, right;
} pipe_env_pair_t;

static SHELL_NONNULL(2) uint8_t
    pipe_env_pairs(sg_effect_operand_bytes_t spec,
                   pipe_env_pair_t pairs[PIPE_ENV_PAIR_LIMIT], bool validate) {
  if (validate && (!spec.data || !spec.length ||
                   spec.length > 2u * PIPE_ENV_PAIR_LIMIT *
                                     (SG_EFFECT_MAX_OPERAND_TEXT + 5u)))
    return 0;
  shell_netstring_iter_t iter;
  shell_netstring_iter_init(&iter, (const unsigned char *)spec.data,
                            spec.length);
  unsigned count = 0;
  for (;;) {
    shell_netstring_view_t left, right;
    shell_netstring_status_t status = shell_netstring_iter_next(&iter, &left);
    if (status == SHELL_NETSTRING_DONE)
      return (uint8_t)count;
    if (status != SHELL_NETSTRING_OK ||
        shell_netstring_iter_next(&iter, &right) != SHELL_NETSTRING_OK)
      return 0;
    pipe_env_pair_t pair = {
        {(const char *)left.payload, left.payload_length},
        {(const char *)right.payload, right.payload_length}};
    if (validate) {
      if (count == PIPE_ENV_PAIR_LIMIT || !pair.left.length ||
          !pair.right.length || !valid_operand_bytes(pair.left) ||
          !valid_operand_bytes(pair.right))
        return 0;
      for (unsigned j = 0; j < count; ++j)
        if (equal_operand_bytes(pair.left, pairs[j].left) &&
            equal_operand_bytes(pair.right, pairs[j].right))
          return 0;
    }
    pairs[count++] = pair;
  }
}

/* The small install-time grammar is also the projection for a cold
 * comparison. Only installation needs width and disjointness checks;
 * no names, options or collation equivalence are built into the engine. */
static SHELL_NONNULL(2) uint8_t
    pipe_env_classes(sg_effect_operand_bytes_t spec,
                     pipe_env_value_t out[PIPE_ENV_VALUE_LIMIT],
                     bool validate) {
  const size_t max_bytes =
      PIPE_ENV_CLASS_LIMIT *
      (EFFECT_SETTING_SET_LIMIT * (SG_EFFECT_MAX_OPERAND_TEXT + 5u) + 8u);
  if (validate && (!spec.data || !spec.length || spec.length > max_bytes))
    return 0;
  shell_netstring_iter_t groups;
  shell_netstring_iter_init(&groups, (const unsigned char *)spec.data,
                            spec.length);
  unsigned id = 0, count = 0;
  for (;;) {
    shell_netstring_view_t group;
    shell_netstring_status_t status =
        shell_netstring_iter_next(&groups, &group);
    if (status == SHELL_NETSTRING_DONE)
      return (uint8_t)count;
    ++id;
    if (status != SHELL_NETSTRING_OK || (validate && id > PIPE_ENV_CLASS_LIMIT))
      return 0;
    shell_netstring_iter_t members;
    shell_netstring_iter_init(&members, group.payload, group.payload_length);
    unsigned group_count = 0;
    for (;;) {
      shell_netstring_view_t value;
      status = shell_netstring_iter_next(&members, &value);
      if (status == SHELL_NETSTRING_DONE)
        break;
      ++group_count;
      if (status != SHELL_NETSTRING_OK ||
          (validate &&
           (group_count > EFFECT_SETTING_SET_LIMIT || !value.payload_length ||
            value.payload_length > SG_EFFECT_MAX_OPERAND_TEXT ||
            memchr(value.payload, 0, value.payload_length))))
        return 0;
      sg_effect_operand_bytes_t bytes = {(const char *)value.payload,
                                         value.payload_length};
      if (validate)
        for (unsigned j = 0; j < count; ++j)
          if (equal_operand_bytes(bytes, out[j].bytes))
            return 0;
      out[count++] = (pipe_env_value_t){bytes, (uint8_t)id};
    }
    if (validate && !group_count)
      return 0;
  }
}

static bool valid_effective_env_profile(const char *text, size_t length,
                                        bool is_set, bool allow_empty) {
  size_t max_value =
      is_set ? EFFECT_SETTING_SET_LIMIT * (SG_EFFECT_MAX_OPERAND_TEXT + 5u)
             : SG_EFFECT_MAX_OPERAND_TEXT;
  if (!text ||
      length > ENV_PREFIX_WIDTH * (SG_EFFECT_MAX_OPERAND_TEXT + 1u) + max_value)
    return false;
  const char *separator = memchr(text, '=', length);
  if (!separator)
    return false;
  size_t profile = (size_t)(separator - text);
  sg_effect_operand_bytes_t value = {separator + 1u, length - profile - 1u};
  return valid_env_profile(text, profile) &&
         (is_set         ? valid_setting_set(value)
          : value.length ? valid_operand_bytes(value)
                         : allow_empty);
}

static bool valid_short_setting_option(sg_effect_operand_bytes_t option) {
  return option.length == 2u && option.data[0] == '-' &&
         ((option.data[1] >= 'a' && option.data[1] <= 'z') ||
          (option.data[1] >= 'A' && option.data[1] <= 'Z'));
}

/* Both validation and evaluation use the same normalized setting grammar
 * for the helper's independently admitted argv. */
static SHELL_NONNULL(1) sg_effect_kind_t
    helper_setting_projection_kind(const sg_effect_clause_t *clause) {
  switch (clause->kind) {
  case SG_EFFECT_COMMAND_HELPER_LAST_MARKER_IS:
    return SG_EFFECT_COMMAND_LAST_MARKER_IS;
  case SG_EFFECT_COMMAND_HELPER_LAST_OPTION_DECIMAL_RANGE:
    return SG_EFFECT_COMMAND_LAST_OPTION_DECIMAL_RANGE;
  default:
    return valid_short_setting_option(
               clause->operand_model->helper_value_prefix)
               ? SG_EFFECT_COMMAND_LAST_SHORT_OPTION_IN_SET
               : SG_EFFECT_COMMAND_LAST_OPTION_IN_SET;
  }
}

/* Read the same independently declared inner grammar when installing and
 * evaluating a helper rule. Wrapper options are not part of this layout. */
static SHELL_NONNULL(1) sg_effect_operand_model_t
    normalized_helper_setting(const sg_effect_operand_model_t *model) {
  return (sg_effect_operand_model_t){
      .operand_prefix = model->helper_value_prefix,
      .no_file = model->helper_second_path_prefix,
      .setting_stop_marker = model->helper_data_marker,
      .window_value_options = model->helper_data_value_options,
      .setting_empty_is_value = model->setting_empty_is_value,
      .decimal_units = model->decimal_units,
      .decimal_unbounded_values = model->decimal_unbounded_values,
      .maximum_fraction_digits = model->maximum_fraction_digits,
      .setting_marker_values = model->setting_marker_values,
      .setting_equals_only = model->setting_equals_only,
      .setting_allowed_prefixes = model->setting_allowed_prefixes,
      .setting_stop_at_operand = model->setting_stop_at_operand,
      .window_stop_at_double_dash = model->helper_data_stop_at_double_dash,
      .window_short_option_clusters = model->helper_data_short_option_clusters,
      .setting_fallback_markers = model->setting_fallback_markers,
      .setting_opaque_markers = model->setting_opaque_markers,
      .setting_opaque_value_options = model->setting_opaque_value_options,
      .setting_explicit_over_opaque = model->setting_explicit_over_opaque,
  };
}

static SHELL_NONNULL(1) bool valid_setting_alias(
    const sg_effect_operand_model_t *model) {
  sg_effect_operand_bytes_t alias = model->setting_short_alias;
  return !alias.length || (valid_short_setting_option(alias) &&
                           model->setting_option.length > 2u &&
                           !memcmp(model->setting_option.data, "--", 2u));
}

/* A delimiter is never simultaneously a setting token in the declared
 * layout. Distinguish exact markers, attached prefixes, and named options. */
static SHELL_NONNULL(1) bool valid_setting_stop(const sg_effect_clause_t *c) {
  const sg_effect_operand_model_t *model = c->operand_model;
  sg_effect_operand_bytes_t stop = model->setting_stop_marker;
  sg_effect_operand_bytes_t option = model->operand_prefix;
  if (!stop.length)
    return true;
  sg_effect_operand_bytes_t alias = mixed_named_option_kind(c->kind)
                                        ? model->setting_short_alias
                                        : (sg_effect_operand_bytes_t){0};
  if ((alias.length && stop.length >= alias.length &&
       !memcmp(stop.data, alias.data, alias.length)) ||
      (!model->setting_equals_only && equal_operand_bytes(stop, option)) ||
      (c->kind == SG_EFFECT_COMMAND_LAST_MARKER_IS &&
       equal_operand_bytes(stop, model->rejecting_marker)))
    return false;
  if (!option.length || stop.length <= option.length ||
      memcmp(stop.data, option.data, option.length))
    return true;
  switch (c->kind) {
  case SG_EFFECT_COMMAND_LAST_SETTING_IS:
  case SG_EFFECT_COMMAND_LAST_SETTING_IN_SET:
  case SG_EFFECT_COMMAND_LAST_SHORT_OPTION_IN_SET:
    return false;
  case SG_EFFECT_COMMAND_LAST_OPTION_DECIMAL_RANGE:
    return !valid_short_setting_option(option) &&
           stop.data[option.length] != '=';
  case SG_EFFECT_COMMAND_LAST_OPTION_IN_SET:
    return stop.data[option.length] != '=';
  default:
    return true;
  }
}

/* The bounded list is borrowed from the installed model. Validate its
 * framing and option/marker disjointness once at installation. */
static bool valid_window_value_options(sg_effect_operand_bytes_t options,
                                       sg_effect_operand_bytes_t marker) {
  if (!options.length)
    return !options.data;
  if (!valid_setting_set(options))
    return false;
  shell_netstring_iter_t iter;
  shell_netstring_iter_init(&iter, (const unsigned char *)options.data,
                            options.length);
  shell_netstring_view_t field;
  while (shell_netstring_iter_next(&iter, &field) == SHELL_NETSTRING_OK) {
    size_t n = field.payload_length;
    if (n < 2u || field.payload[0] != '-' ||
        (n == 2u && field.payload[1] == '-') || memchr(field.payload, '=', n) ||
        (marker.length >= n && !memcmp(marker.data, field.payload, n) &&
         (marker.length == n || marker.data[n] == '=')))
      return false;
  }
  return true;
}

/* A value-taking option can consume the would-be marker. Reject a
 * declaration whose marker is itself an option spelling, attached alias,
 * or a named option with an attached value. The admitted shape owns all
 * other tokens in the option window. */
static SHELL_NONNULL(1) bool valid_tail_marker_option(
    const sg_effect_operand_model_t *model, sg_effect_operand_bytes_t marker) {
  sg_effect_operand_bytes_t option = model->setting_option;
  sg_effect_operand_bytes_t alias = model->setting_short_alias;
  if (model->setting_stop_marker.length || !valid_setting_alias(model) ||
      !valid_window_value_options(model->window_value_options, marker))
    return false;
  sg_effect_operand_model_t layout = *model;
  layout.setting_option = (sg_effect_operand_bytes_t){0};
  layout.setting_short_alias = (sg_effect_operand_bytes_t){0};
  if (!plain_file_model(&layout))
    return false;
  if (!option.length)
    return true;
  return !memchr(option.data, '=', option.length) &&
         !equal_operand_bytes(option, marker) &&
         !(marker.length > option.length && marker.data[option.length] == '=' &&
           !memcmp(marker.data, option.data, option.length)) &&
         !(alias.length && marker.length >= alias.length &&
           !memcmp(marker.data, alias.data, alias.length));
}

static bool valid_auxiliary_open_modes(unsigned selected) {
  const unsigned modes = (1u << SHELL_DEP_PATH_OPEN_READ) |
                         (1u << SHELL_DEP_PATH_OPEN_TRUNCATE) |
                         (1u << SHELL_DEP_PATH_OPEN_APPEND) |
                         (1u << SHELL_DEP_PATH_OPEN_READ_WRITE);
  return !(selected & ~modes);
}

static SHELL_NONNULL(1) bool valid_auxiliary_selector(
    const sg_effect_clause_t *clause) {
  uint8_t fd = clause->auxiliary_descriptor;
  return valid_auxiliary_open_modes(clause->auxiliary_open_modes) &&
         (!fd || (fd >= SHELL_DEP_LAUNCH_FD_FIRST &&
                  fd < SHELL_DEP_LAUNCH_FD_FIRST + SHELL_DEP_LAUNCH_FD_COUNT));
}

enum { DECIMAL_UNIT_LIMIT = 8 };

static SHELL_NONNULL(1) size_t
    decimal_unit_scale(const shell_netstring_view_t *field) {
  size_t value = 0;
  for (size_t j = 0; j < field->payload_length; ++j) {
    unsigned digit = field->payload[j] - (unsigned)'0';
    if (digit > 9u || value > (SIZE_MAX - digit) / 10u)
      return 0;
    value = value * 10u + digit;
  }
  return value;
}

static bool valid_decimal_units(sg_effect_operand_bytes_t spec) {
  if (!valid_operand_bytes(spec))
    return false;
  shell_netstring_iter_t iter;
  shell_netstring_iter_init(&iter, (const unsigned char *)spec.data,
                            spec.length);
  shell_netstring_view_t suffix, scale;
  sg_effect_operand_bytes_t seen[DECIMAL_UNIT_LIMIT];
  size_t count = 0;
  shell_netstring_status_t status;
  while ((status = shell_netstring_iter_next(&iter, &suffix)) ==
         SHELL_NETSTRING_OK) {
    if (count == DECIMAL_UNIT_LIMIT ||
        shell_netstring_iter_next(&iter, &scale) != SHELL_NETSTRING_OK ||
        !decimal_unit_scale(&scale))
      return false;
    for (size_t j = 0; j < suffix.payload_length; ++j) {
      unsigned char ch = suffix.payload[j];
      if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')))
        return false;
    }
    sg_effect_operand_bytes_t key = {(const char *)suffix.payload,
                                     suffix.payload_length};
    for (size_t j = 0; j < count; ++j)
      if (equal_operand_bytes(key, seen[j]))
        return false;
    seen[count++] = key;
  }
  return status == SHELL_NETSTRING_DONE;
}

typedef struct {
  sg_effect_operand_bytes_t marker, value;
} setting_marker_value_t;

static SHELL_NONNULL(1,
                     2) bool read_setting_marker(shell_netstring_iter_t *iter,
                                                 setting_marker_value_t *out) {
  shell_netstring_view_t marker, value;
  if (shell_netstring_iter_next(iter, &marker) != SHELL_NETSTRING_OK ||
      shell_netstring_iter_next(iter, &value) != SHELL_NETSTRING_OK)
    return false;
  *out = (setting_marker_value_t){
      {(const char *)marker.payload, marker.payload_length},
      {(const char *)value.payload, value.payload_length}};
  return true;
}

/* A leading dash is necessary, but a lone '-' is a data operand.
 * A stand-alone '--' remains available as an explicit window delimiter. */
static bool setting_option_shaped(const void *data, size_t length) {
  return length > 1u && ((const unsigned char *)data)[0] == '-';
}

static bool long_window_marker(sg_effect_operand_bytes_t marker) {
  return marker.data && marker.length >= 2u && !memcmp(marker.data, "--", 2);
}

static bool valid_cluster_flag(sg_effect_operand_bytes_t flag) {
  return long_window_marker(flag) || valid_short_setting_option(flag);
}

static SHELL_NONNULL(1) bool valid_cluster_setting_window(
    const sg_effect_operand_model_t *model) {
  return !model->window_short_option_clusters ||
         !model->setting_stop_marker.length ||
         long_window_marker(model->setting_stop_marker);
}

static SHELL_NONNULL(1) bool valid_setting_value_marker(
    const sg_effect_clause_t *clause, sg_effect_operand_bytes_t marker) {
  const sg_effect_operand_model_t *model = clause->operand_model;
  if (marker.length < 2u || marker.data[0] != '-' ||
      (marker.length == 2u && marker.data[1] == '-') ||
      memchr(marker.data, '=', marker.length) ||
      (model->window_short_option_clusters && !long_window_marker(marker) &&
       !valid_short_setting_option(marker)) ||
      (model->setting_stop_at_operand &&
       !setting_option_shaped(marker.data, marker.length)) ||
      equal_operand_bytes(marker, model->setting_stop_marker) ||
      !valid_window_value_options(model->window_value_options, marker))
    return false;
  sg_effect_operand_model_t marker_layout = *model;
  sg_effect_clause_t marker_clause = *clause;
  marker_layout.setting_stop_marker = marker;
  marker_clause.operand_model = &marker_layout;
  return valid_setting_stop(&marker_clause);
}

static SHELL_NONNULL(1) bool valid_setting_marker_values(
    const sg_effect_clause_t *clause) {
  const sg_effect_operand_model_t *model = clause->operand_model;
  sg_effect_operand_bytes_t spec = model->setting_marker_values;
  if (!spec.length)
    return !spec.data;
  if (!valid_operand_bytes(spec))
    return false;
  shell_netstring_iter_t iter;
  shell_netstring_iter_init(&iter, (const unsigned char *)spec.data,
                            spec.length);
  sg_effect_operand_bytes_t seen[EFFECT_SETTING_SET_LIMIT];
  size_t count = 0;
  while (iter.offset < iter.length) {
    setting_marker_value_t entry;
    if (count == EFFECT_SETTING_SET_LIMIT ||
        !read_setting_marker(&iter, &entry) ||
        !valid_setting_value_marker(clause, entry.marker) ||
        (!entry.value.length && !model->setting_empty_is_value))
      return false;
    for (size_t j = 0; j < count; ++j)
      if (equal_operand_bytes(seen[j], entry.marker))
        return false;
    seen[count++] = entry.marker;
  }
  return count != 0;
}

static SHELL_NONNULL(1) bool valid_setting_state_markers(
    const sg_effect_clause_t *clause, sg_effect_operand_bytes_t spec,
    sg_effect_operand_bytes_t disjoint) {
  const sg_effect_operand_model_t *model = clause->operand_model;
  if (!spec.length)
    return !spec.data;
  if (!valid_operand_bytes(spec) || !valid_setting_set(spec))
    return false;
  shell_netstring_iter_t iter;
  shell_netstring_iter_init(&iter, (const unsigned char *)spec.data,
                            spec.length);
  shell_netstring_view_t field;
  while (shell_netstring_iter_next(&iter, &field) == SHELL_NETSTRING_OK) {
    sg_effect_operand_bytes_t marker = {(const char *)field.payload,
                                        field.payload_length};
    if (!valid_setting_value_marker(clause, marker))
      return false;
    shell_netstring_iter_t other;
    sg_effect_operand_bytes_t values = model->setting_marker_values;
    shell_netstring_iter_init(&other, (const unsigned char *)values.data,
                              values.length);
    setting_marker_value_t entry;
    while (read_setting_marker(&other, &entry))
      if (equal_operand_bytes(marker, entry.marker))
        return false;
    shell_netstring_iter_init(&other, disjoint.data, disjoint.length);
    shell_netstring_view_t other_field;
    while (shell_netstring_iter_next(&other, &other_field) ==
           SHELL_NETSTRING_OK)
      if (equal_operand_bytes(marker, (sg_effect_operand_bytes_t){
                                          (const char *)other_field.payload,
                                          other_field.payload_length}))
        return false;
  }
  return true;
}

static bool setting_supports_state_sources(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_LAST_MARKER_IS ||
         kind == SG_EFFECT_COMMAND_LAST_OPTION_IN_SET ||
         kind == SG_EFFECT_COMMAND_LAST_SHORT_OPTION_IN_SET ||
         kind == SG_EFFECT_COMMAND_LAST_OPTION_DECIMAL_RANGE;
}

static SHELL_NONNULL(1) bool valid_setting_fallback_markers(
    const sg_effect_clause_t *clause) {
  return valid_setting_state_markers(
      clause, clause->operand_model->setting_fallback_markers,
      (sg_effect_operand_bytes_t){0});
}

static SHELL_NONNULL(1) bool valid_setting_opaque_value_options(
    const sg_effect_clause_t *clause) {
  const sg_effect_operand_model_t *model = clause->operand_model;
  sg_effect_operand_bytes_t options = model->setting_opaque_value_options;
  if (!valid_setting_state_markers(clause, options,
                                   model->setting_fallback_markers) ||
      !valid_setting_state_markers(clause, options,
                                   model->setting_opaque_markers))
    return false;
  if (clause->kind == SG_EFFECT_COMMAND_LAST_MARKER_IS &&
      (!valid_window_value_options(options, model->accepting_marker) ||
       !valid_window_value_options(options, model->rejecting_marker)))
    return false;
  shell_netstring_iter_t iter;
  shell_netstring_iter_init(&iter, options.data, options.length);
  shell_netstring_view_t field;
  while (shell_netstring_iter_next(&iter, &field) == SHELL_NETSTRING_OK) {
    sg_effect_operand_bytes_t option = {(const char *)field.payload,
                                        field.payload_length};
    /* Equals-only frees the bare spelling for an exact marker, not
     * another value-taking option that would also own --name=VALUE. */
    if (model->setting_equals_only &&
        equal_operand_bytes(option, model->operand_prefix))
      return false;
    if (!long_window_marker(option) && !(model->window_short_option_clusters &&
                                         valid_short_setting_option(option)))
      return false;
  }
  return true;
}

static bool auxiliary_pipe_scope_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_PIPE_OUTPUT_TO_AUXILIARY ||
         kind == SG_EFFECT_COMMAND_AUX_PIPE_FROM;
}

static bool receiving_pipe_scope_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_STDIN_PIPE_FROM ||
         kind == SG_EFFECT_COMMAND_AUX_PIPE_FROM;
}

static SHELL_NONNULL(1) bool valid_launch_tree_scope(
    const sg_effect_clause_t *clause) {
  return clause->path &&
         (clause->launch_root_union
              ? valid_anchored_path_root_frames(
                    clause->path, clause->path_length,
                    clause->scope_path_at_command_cwd)
              : valid_path_components(clause->path, clause->path_length, true));
}

static SHELL_NONNULL(1) bool valid_environment_selector(
    const sg_effect_clause_t *c) {
  return c->owner_policy &&
         (c->workspace_root_precedence
              ? valid_env_profile(c->environment_precedence,
                                  c->environment_precedence_length)
              : valid_environment_name(c->environment_name,
                                       c->environment_name_length)) &&
         (!env_workspace_output_kind(c->kind) || c->output_descriptor == 1 ||
          c->output_descriptor == 2) &&
         (!env_workspace_auxiliary_list_kind(c->kind) ||
          valid_auxiliary_selector(c)) &&
         (c->kind != SG_EFFECT_COMMAND_AUX_FILE_IS_ENV_PATH ||
          (c->auxiliary_descriptor && valid_auxiliary_selector(c))) &&
         (c->kind != SG_EFFECT_COMMAND_OUTPUT_FILE_MODE_IN_ENV_PATH_LIST ||
          (c->required_output_file_modes &&
           !(c->required_output_file_modes & ~SHELL_DEP_LAUNCH_WRITE_FILE)));
}

static SHELL_NONNULL(1) bool valid_file_scope(const sg_effect_clause_t *c) {
  if (!file_kind(c->kind))
    return false;
  if (direct_open_scope_kind(c->kind)) {
    uint16_t modes = c->kind == SG_EFFECT_INPUT_OPEN
                         ? OPEN_BUDGET_READ | OPEN_BUDGET_RDWR
                     : c->kind == SG_EFFECT_OUTPUT_OPEN
                         ? OPEN_BUDGET_WRITE | OPEN_BUDGET_RDWR
                         : 0u;
    if (c->path_open_modes & ~modes)
      return false;
  }
  if (pathname_budget_kind(c->kind) &&
      (c->path_open_modes & ~OPEN_BUDGET_MODES))
    return false;
  if (c->kind == SG_EFFECT_PATHNAME_OPEN_BUDGET_IN_CWD_TREE)
    return !c->file_path_match &&
           (c->path ? valid_relative_setup_path(c->path, c->path_length)
                    : !c->path_length);
  sg_effect_path_match_t match = scope_path_match(c);
  if (lexical_tree_union_mode(match))
    return direct_open_scope_kind(c->kind) && !c->setup_path_at_open_cwd &&
           c->path && valid_path_root_frames(c->path, c->path_length);
  if (match > SG_EFFECT_PATH_OUTSIDE_TREE)
    return false;
  if (c->setup_path_at_open_cwd && direct_open_scope_kind(c->kind))
    return valid_relative_setup_path(c->path, c->path_length);
  bool tree = match != SG_EFFECT_PATH_EXACT;
  return c->path ? valid_path_components(c->path, c->path_length, tree)
                 : !tree && !c->path_length;
}

static SHELL_NONNULL(1, 2) bool valid_operand_clause(
    const sg_effect_clause_t *c, const sg_effect_operand_model_t *model) {
  if (!valid_operand_model(model))
    return false;
  bool scalar_window =
      c->kind == SG_EFFECT_COMMAND_KEY ||
      c->kind == SG_EFFECT_COMMAND_OCTAL_MODE_MASK ||
      c->kind == SG_EFFECT_COMMAND_DECIMAL_IN_RANGE ||
      destination_kind(c->kind) || c->kind == SG_EFFECT_COMMAND_FILE_OPERAND ||
      file_requirement_kind(c->kind) || env_workspace_operand_kind(c->kind) ||
      ((literal_source_kind(c->kind) || protected_parameter_kind(c->kind)) &&
       !helper_origin_kind(c->kind));
  bool marked_word_fields =
      source_field_bounds(c->kind) && model->data_window_marker.length;
  bool direct_data_window =
      marked_data_kind(c->kind) || marked_word_fields ||
      (c->kind == SG_EFFECT_COMMAND_ARG_TAIL_NO_PREFIX &&
       c->argument_marker_length) ||
      ((lexical_tail_window_kind(c->kind) || scalar_window) &&
       model->data_window_marker.length);
  bool named_setting_window =
      c->kind == SG_EFFECT_COMMAND_LAST_OPTION_IN_SET ||
      c->kind == SG_EFFECT_COMMAND_LAST_SHORT_OPTION_IN_SET ||
      c->kind == SG_EFFECT_COMMAND_LAST_OPTION_DECIMAL_RANGE;
  if (((model->window_positional_data &&
        (!direct_data_window || !model->setting_stop_at_operand)) ||
       (model->window_stop_at_double_dash && !direct_data_window &&
        !named_setting_window &&
        !((c->kind == SG_EFFECT_COMMAND_ARGV_TAIL ||
           c->kind == SG_EFFECT_COMMAND_HELPER_KEY) &&
          c->argument_marker_length) &&
        !(helper_argument_kind(c->kind) &&
          model->helper_window_marker.length))))
    return false;
  if ((model->decimal_units.data || model->decimal_units.length ||
       model->maximum_fraction_digits || model->decimal_unbounded_values.data ||
       model->decimal_unbounded_values.length) &&
      ((c->kind != SG_EFFECT_COMMAND_DECIMAL_IN_RANGE &&
        c->kind != SG_EFFECT_COMMAND_HELPER_DECIMAL_IN_RANGE &&
        c->kind != SG_EFFECT_COMMAND_LAST_OPTION_DECIMAL_RANGE &&
        c->kind != SG_EFFECT_COMMAND_HELPER_LAST_OPTION_DECIMAL_RANGE) ||
       model->maximum_fraction_digits > 18u ||
       !valid_decimal_units(model->decimal_units) ||
       !valid_operand_bytes(model->decimal_unbounded_values) ||
       (model->decimal_unbounded_values.length &&
        !valid_setting_set(model->decimal_unbounded_values))))
    return false;
  if ((model->setting_marker_values.data ||
       model->setting_marker_values.length) &&
      c->kind != SG_EFFECT_COMMAND_HELPER_LAST_OPTION_IN_SET &&
      ((c->kind != SG_EFFECT_COMMAND_LAST_OPTION_IN_SET &&
        c->kind != SG_EFFECT_COMMAND_LAST_SHORT_OPTION_IN_SET) ||
       !valid_setting_marker_values(c)))
    return false;
  if (model->data_window_offset) {
    bool marker =
        c->kind == SG_EFFECT_COMMAND_ARG_TAIL_NO_PREFIX
            ? c->argument_marker_length != 0
        : scalar_window
            ? model->data_window_marker.length != 0
            : (helper_origin_kind(c->kind) ||
               c->kind == SG_EFFECT_COMMAND_HELPER_DATA_TAIL_NO_PREFIX ||
               c->kind == SG_EFFECT_COMMAND_HELPER_KEY ||
               helper_glob_kind(c->kind) || helper_typed_value_kind(c->kind)) &&
                  model->helper_data_marker.length != 0;
    if (!marker || model->data_window_offset >= SHELL_DEP_MAX_TOKENS)
      return false;
  }
  if (model->helper_window_marker.length) {
    if (scalar_window || marked_word_fields) {
      sg_effect_operand_model_t layout = *model;
      layout.operand_prefix = (sg_effect_operand_bytes_t){0};
      layout.no_file = (sg_effect_operand_bytes_t){0};
      layout.unresolved_prefix = (sg_effect_operand_bytes_t){0};
      if (marked_word_fields)
        layout.from_end = false;
      if (!valid_tail_marker_option(&layout, model->data_window_marker))
        return false;
    } else if (!helper_argument_kind(c->kind) &&
               !lexical_tail_window_kind(c->kind)) {
      return false;
    }
  }
  if (model->helper_second_path_prefix.length &&
      !helper_path_pair_kind(c->kind) &&
      c->kind != SG_EFFECT_COMMAND_HELPER_KEY &&
      !helper_last_setting_kind(c->kind))
    return false;
  if ((model->setting_fallback_markers.data ||
       model->setting_fallback_markers.length) &&
      !helper_last_setting_kind(c->kind) &&
      (!setting_supports_state_sources(c->kind) ||
       !valid_setting_fallback_markers(c)))
    return false;
  if ((model->setting_opaque_markers.data ||
       model->setting_opaque_markers.length) &&
      !helper_last_setting_kind(c->kind) &&
      (!setting_supports_state_sources(c->kind) ||
       !valid_setting_state_markers(c, model->setting_opaque_markers,
                                    model->setting_fallback_markers)))
    return false;
  if ((model->setting_opaque_value_options.data ||
       model->setting_opaque_value_options.length) &&
      !helper_last_setting_kind(c->kind) &&
      (!setting_supports_state_sources(c->kind) ||
       !valid_setting_opaque_value_options(c)))
    return false;
  if (model->setting_explicit_over_opaque &&
      !model->setting_opaque_markers.length &&
      !model->setting_opaque_value_options.length)
    return false;
  if (model->setting_allowed_prefixes && !setting_set_kind(c->kind) &&
      c->kind != SG_EFFECT_COMMAND_HELPER_LAST_OPTION_IN_SET)
    return false;
  if (model->setting_equals_only) {
    bool helper = helper_last_setting_kind(c->kind);
    sg_effect_operand_bytes_t option =
        helper ? model->helper_value_prefix : model->setting_option;
    sg_effect_operand_bytes_t alias =
        helper ? model->helper_second_path_prefix : model->setting_short_alias;
    if ((c->kind != SG_EFFECT_COMMAND_LAST_OPTION_IN_SET &&
         c->kind != SG_EFFECT_COMMAND_LAST_OPTION_DECIMAL_RANGE &&
         c->kind != SG_EFFECT_COMMAND_HELPER_LAST_OPTION_IN_SET &&
         c->kind != SG_EFFECT_COMMAND_HELPER_LAST_OPTION_DECIMAL_RANGE) ||
        option.length <= 2u || memcmp(option.data, "--", 2) || alias.length)
      return false;
  }
  bool direct_marker_window = c->kind == SG_EFFECT_COMMAND_LAST_MARKER_IS ||
                              c->kind == SG_EFFECT_COMMAND_MARKER_ABSENT;
  if (((model->window_short_option_clusters && !named_setting_window &&
        !direct_marker_window) ||
       (model->setting_stop_at_operand && !named_setting_window &&
        !direct_marker_window && !helper_last_setting_kind(c->kind)))) {
    sg_effect_operand_bytes_t marker;
    if (scalar_window || marked_word_fields)
      marker = model->data_window_marker;
    else if (lexical_tail_window_kind(c->kind))
      marker = model->path_window_marker;
    else if (model->window_short_option_clusters &&
             helper_argument_kind(c->kind))
      marker = model->helper_window_marker;
    else if (marked_data_kind(c->kind) ||
             c->kind == SG_EFFECT_COMMAND_ARG_TAIL_NO_PREFIX ||
             (model->window_short_option_clusters &&
              (c->kind == SG_EFFECT_COMMAND_HELPER_KEY ||
               c->kind == SG_EFFECT_COMMAND_ARGV_TAIL)))
      marker = (sg_effect_operand_bytes_t){c->argument_marker,
                                           c->argument_marker_length};
    else
      return false;
    if (!marker.data || !setting_option_shaped(marker.data, marker.length) ||
        (model->window_short_option_clusters && memcmp(marker.data, "--", 2)))
      return false;
  }
  if (named_setting_window || direct_marker_window) {
    sg_effect_operand_bytes_t values = model->window_value_options;
    if (!valid_cluster_setting_window(model))
      return false;
    if (direct_marker_window && model->window_short_option_clusters &&
        (!valid_cluster_flag(model->accepting_marker) ||
         (model->rejecting_marker.length &&
          !valid_cluster_flag(model->rejecting_marker))))
      return false;
    if (!valid_window_value_options(values, model->setting_option) ||
        !valid_window_value_options(values, model->setting_short_alias) ||
        !valid_window_value_options(values, model->setting_stop_marker))
      return false;
    if (direct_marker_window && model->setting_stop_at_operand &&
        (!setting_option_shaped(model->accepting_marker.data,
                                model->accepting_marker.length) ||
         (model->rejecting_marker.length &&
          !setting_option_shaped(model->rejecting_marker.data,
                                 model->rejecting_marker.length))))
      return false;
  }
  if (model->window_value_options.length &&
      !(named_setting_window || direct_marker_window || marked_word_fields ||
        marked_data_kind(c->kind) ||
        (c->kind == SG_EFFECT_COMMAND_ARG_TAIL_NO_PREFIX &&
         c->argument_marker_length) ||
        ((c->kind == SG_EFFECT_COMMAND_ARGV_TAIL ||
          c->kind == SG_EFFECT_COMMAND_HELPER_KEY) &&
         c->argument_marker_length) ||
        ((helper_argument_kind(c->kind) || lexical_tail_window_kind(c->kind) ||
          scalar_window) &&
         model->helper_window_marker.length)))
    return false;
  if (model->helper_file_relative_to_invocation && !helper_path_kind(c->kind) &&
      !helper_workspace_executable_kind(c->kind) &&
      c->kind != SG_EFFECT_COMMAND_HELPER_KEY)
    return false;
  if (model->helper_data_stop_at_double_dash &&
      c->kind != SG_EFFECT_COMMAND_HELPER_LAST_OPTION_IN_SET &&
      c->kind != SG_EFFECT_COMMAND_HELPER_LAST_OPTION_DECIMAL_RANGE &&
      (!model->helper_data_marker.length || helper_last_setting_kind(c->kind)))
    return false;
  if (model->helper_data_positional &&
      ((c->kind != SG_EFFECT_COMMAND_HELPER_ARG_IN_MARKED_TAIL &&
        c->kind != SG_EFFECT_COMMAND_HELPER_DATA_TAIL_NO_PREFIX &&
        c->kind != SG_EFFECT_COMMAND_HELPER_KEY && !helper_path_kind(c->kind) &&
        !helper_origin_kind(c->kind) && !helper_typed_value_kind(c->kind) &&
        !helper_glob_kind(c->kind)) ||
       !model->helper_data_stop_at_operand))
    return false;
  if ((model->helper_data_stop_at_operand ||
       model->helper_data_short_option_clusters)) {
    sg_effect_operand_bytes_t marker = model->helper_data_marker;
    if (helper_last_setting_kind(c->kind)) {
      if (model->helper_data_stop_at_operand)
        return false;
    } else if (!marker.data ||
               !setting_option_shaped(marker.data, marker.length) ||
               (model->helper_data_short_option_clusters &&
                memcmp(marker.data, "--", 2))) {
      return false;
    }
  }
  if (!helper_last_setting_kind(c->kind) &&
      (model->helper_data_marker.length ||
       model->helper_data_value_options.length ||
       model->helper_data_value_options.data)) {
    sg_effect_operand_model_t inner = {
        .window_value_options = model->helper_data_value_options,
    };
    bool target = helper_path_pair_kind(c->kind);
    bool key = c->kind == SG_EFFECT_COMMAND_HELPER_KEY;
    if ((!target && !key && !helper_origin_kind(c->kind) &&
         !helper_glob_kind(c->kind) &&
         c->kind != SG_EFFECT_COMMAND_HELPER_ARG_IN_MARKED_TAIL &&
         c->kind != SG_EFFECT_COMMAND_HELPER_DATA_TAIL_NO_PREFIX &&
         !helper_typed_value_kind(c->kind) &&
         !helper_file_tree_kind(c->kind)) ||
        !model->helper_data_marker.length ||
        (target ? (c->helper_second_path_argument <= c->helper_path_argument ||
                   c->helper_second_path_argument >= SHELL_DEP_MAX_TOKENS)
                : (!c->helper_path_argument ||
                   c->helper_path_argument >= SHELL_DEP_MAX_TOKENS)) ||
        !valid_tail_marker_option(&inner, model->helper_data_marker))
      return false;
  }
  if (c->kind == SG_EFFECT_COMMAND_HELPER_DATA_TAIL_NO_PROTECTED_PARAMETER &&
      !model->helper_data_marker.length)
    return false;
  if (declared_setting_kind(c->kind) && !valid_setting_stop(c))
    return false;
  if (model->setting_empty_is_value && !setting_set_kind(c->kind) &&
      c->kind != SG_EFFECT_COMMAND_LAST_SETTING_IS &&
      c->kind != SG_EFFECT_COMMAND_LAST_OPTION_VALUE_IS &&
      c->kind != SG_EFFECT_COMMAND_HELPER_LAST_OPTION_IN_SET)
    return false;
  if (model->lexical_absolute_route_key && !command_byte_key_kind(c->kind))
    return false;
  if (model->route_key_relative_to_invocation &&
      (!model->lexical_absolute_route_key ||
       (c->kind == SG_EFFECT_COMMAND_HELPER_KEY &&
        !model->helper_file_relative_to_invocation)))
    return false;
  if (model->strip_key_suffix && c->kind != SG_EFFECT_COMMAND_KEY)
    return false;
  if (helper_argument_kind(c->kind)) {
    sg_effect_operand_bytes_t marker = model->helper_window_marker;
    bool origin = helper_origin_kind(c->kind);
    bool executable = helper_executable_kind(c->kind);
    bool wrapper_routes =
        c->kind == SG_EFFECT_COMMAND_HELPER_WRAPPER_DESCRIPTOR_ROUTES;
    bool wrapper_aux =
        c->kind == SG_EFFECT_COMMAND_HELPER_WRAPPER_AUX_LACKS_FILE_IN_TREE;
    bool wrapper_stdio_file =
        c->kind == SG_EFFECT_COMMAND_HELPER_WRAPPER_STDIO_FILE_IN_TREE;
    bool valid_constraint =
        helper_literal_origin_kind(c->kind)
            ? !c->path && !c->path_length && c->helper_value_argument
        : origin ? valid_environment_name(c->protected_parameter,
                                          c->protected_parameter_length)
        : helper_file_root_union(c->kind)
            ? valid_path_root_frames(c->path, c->path_length)
        : (helper_path_kind(c->kind) || executable)
            ? valid_path_components(c->path, c->path_length, true)
            : c->minimum_decimal <= c->maximum_decimal;
    if (wrapper_routes) {
      unsigned allowed = c->wrapper_route_descriptor
                             ? SHELL_DEP_LAUNCH_WRITE_EXPLICIT |
                                   SHELL_DEP_LAUNCH_WRITE_INHERITED
                             : SHELL_DEP_LAUNCH_STDIN_EXPLICIT |
                                   SHELL_DEP_LAUNCH_STDIN_INHERITED |
                                   SHELL_DEP_LAUNCH_STDIN_NO_READ;
      valid_constraint =
          !c->path && !c->path_length && c->wrapper_route_descriptor <= 2u &&
          !c->allowed_wrapper_nonfile_routes && c->allowed_wrapper_routes &&
          !(c->allowed_wrapper_routes & ~allowed);
    }
    if (wrapper_stdio_file) {
      unsigned allowed =
          c->wrapper_route_descriptor
              ? SHELL_DEP_LAUNCH_WRITE_PIPE | SHELL_DEP_LAUNCH_WRITE_CLOSED |
                    SHELL_DEP_LAUNCH_WRITE_NONE
              : SHELL_DEP_LAUNCH_STDIN_DOCUMENT | SHELL_DEP_LAUNCH_STDIN_PIPE |
                    SHELL_DEP_LAUNCH_STDIN_NULL |
                    SHELL_DEP_LAUNCH_STDIN_NO_READ;
      valid_constraint =
          valid_launch_tree_scope(c) && c->wrapper_route_descriptor <= 2u &&
          !(c->allowed_wrapper_nonfile_routes & ~allowed) &&
          (c->wrapper_route_descriptor
               ? !(c->allowed_wrapper_routes & ~SHELL_DEP_LAUNCH_WRITE_FILE)
               : !c->allowed_wrapper_routes);
    }
    if (wrapper_aux)
      valid_constraint = c->path &&
                         valid_path_components(c->path, c->path_length, true) &&
                         valid_auxiliary_selector(c);
    if (helper_glob_kind(c->kind)) {
      bool cardinality = helper_field_cardinality(c->kind);
      valid_constraint = (cardinality ? c->minimum_fields <= c->maximum_fields
                                      : !c->path && !c->path_length) &&
                         (model->helper_data_marker.length ||
                          c->helper_source_positional_tail) &&
                         c->helper_path_argument < SHELL_DEP_MAX_TOKENS &&
                         model->source_spelling.length &&
                         c->helper_glob_source_word < SHELL_DEP_MAX_TOKENS &&
                         valid_setting_set(model->source_spelling) &&
                         (c->count_only_pathname_matches ||
                          c->source_require_pathname_evidence ||
                          (model->literal_fallback.length &&
                           valid_setting_set(model->literal_fallback)));
    }
    if (helper_workspace_selector_kind(c->kind))
      valid_constraint =
          c->helper_path_argument < SHELL_DEP_MAX_TOKENS &&
          !model->operand_prefix.length && !model->no_file.length &&
          (c->workspace_root_precedence
               ? valid_env_profile(c->environment_precedence,
                                   c->environment_precedence_length)
               : valid_environment_name(c->environment_name,
                                        c->environment_name_length));
    if (c->kind == SG_EFFECT_COMMAND_HELPER_ARG_IN_MARKED_TAIL)
      valid_constraint =
          !c->path && !c->path_length && model->helper_data_marker.length &&
          !model->helper_value_prefix.length &&
          c->helper_marked_field_argument >=
              c->helper_value_argument + !model->helper_data_positional &&
          c->helper_marked_field_argument < SHELL_DEP_MAX_TOKENS;
    if (c->kind == SG_EFFECT_COMMAND_HELPER_DATA_TAIL_NO_PREFIX)
      valid_constraint = !c->path && !c->path_length &&
                         c->helper_value_argument < SHELL_DEP_MAX_TOKENS &&
                         model->helper_data_marker.length &&
                         model->helper_value_prefix.length;
    if (c->kind == SG_EFFECT_COMMAND_HELPER_OCTAL_MODE_MASK)
      valid_constraint = c->allowed_mode_bits <= 07777u &&
                         !(c->required_mode_bits & ~c->allowed_mode_bits);
    if (c->kind == SG_EFFECT_COMMAND_HELPER_DESTINATION_IS)
      valid_constraint = c->destination_length &&
                         valid_operand_bytes((sg_effect_operand_bytes_t){
                             c->destination, c->destination_length});
    bool last_marker = c->kind == SG_EFFECT_COMMAND_HELPER_LAST_MARKER_IS;
    if (last_marker) {
      sg_effect_operand_bytes_t accept = model->helper_accepting_marker;
      sg_effect_operand_bytes_t reject = model->helper_rejecting_marker;
      sg_effect_operand_bytes_t stop = model->helper_data_marker;
      sg_effect_operand_bytes_t values = model->helper_data_value_options;
      sg_effect_operand_bytes_t fallback = {c->setting_value,
                                            c->setting_value_length};
      sg_effect_operand_model_t inner = normalized_helper_setting(model);
      sg_effect_clause_t setting = {.kind = SG_EFFECT_COMMAND_LAST_MARKER_IS,
                                    .operand_model = &inner};
      valid_constraint =
          accept.length && reject.length &&
          (!model->helper_data_short_option_clusters ||
           (valid_cluster_flag(accept) && valid_cluster_flag(reject) &&
            (!stop.length || long_window_marker(stop)))) &&
          (!model->setting_stop_at_operand ||
           (setting_option_shaped(accept.data, accept.length) &&
            setting_option_shaped(reject.data, reject.length))) &&
          valid_operand_bytes(fallback) &&
          !equal_operand_bytes(accept, reject) &&
          !equal_operand_bytes(stop, accept) &&
          !equal_operand_bytes(stop, reject) &&
          valid_window_value_options(values, accept) &&
          valid_window_value_options(values, reject) &&
          valid_window_value_options(values, stop) &&
          valid_setting_fallback_markers(&setting) &&
          valid_setting_state_markers(&setting, inner.setting_opaque_markers,
                                      inner.setting_fallback_markers) &&
          valid_setting_opaque_value_options(&setting);
    }
    bool last_decimal =
        c->kind == SG_EFFECT_COMMAND_HELPER_LAST_OPTION_DECIMAL_RANGE;
    bool last_option =
        c->kind == SG_EFFECT_COMMAND_HELPER_LAST_OPTION_IN_SET || last_decimal;
    if (last_option) {
      sg_effect_operand_bytes_t option = model->helper_value_prefix;
      sg_effect_operand_bytes_t alias = model->helper_second_path_prefix;
      sg_effect_operand_bytes_t stop = model->helper_data_marker;
      sg_effect_operand_bytes_t values = model->helper_data_value_options;
      sg_effect_operand_model_t inner = normalized_helper_setting(model);
      sg_effect_clause_t setting = {.kind = helper_setting_projection_kind(c),
                                    .operand_model = &inner};
      valid_constraint =
          ((option.length > 2u && !memcmp(option.data, "--", 2)) ||
           valid_short_setting_option(option)) &&
          !memchr(option.data, '=', option.length) &&
          valid_setting_alias(&inner) && valid_setting_stop(&setting) &&
          valid_cluster_setting_window(&inner) &&
          valid_window_value_options(values, option) &&
          valid_window_value_options(values, alias) &&
          valid_window_value_options(values, stop) &&
          (last_decimal || valid_setting_marker_values(&setting)) &&
          valid_setting_fallback_markers(&setting) &&
          valid_setting_state_markers(&setting, inner.setting_opaque_markers,
                                      inner.setting_fallback_markers) &&
          valid_setting_opaque_value_options(&setting) &&
          (last_decimal ? c->minimum_decimal <= c->maximum_decimal
                        : valid_setting_set_with_empty(
                              (sg_effect_operand_bytes_t){
                                  c->setting_value, c->setting_value_length},
                              model->setting_empty_is_value &&
                                  !model->setting_allowed_prefixes));
    }
    if (helper_path_pair_kind(c->kind)) {
      if (!c->helper_second_path_argument ||
          c->helper_path_argument == c->helper_second_path_argument ||
          (c->kind == SG_EFFECT_COMMAND_HELPER_TARGET_TAIL_BELOW_ROOT &&
           c->helper_path_argument > c->helper_second_path_argument))
        return false;
      valid_constraint =
          c->path ? valid_path_components(c->path, c->path_length, true)
                  : !c->path_length;
    }
    if (!c->owner_policy || !c->peer_policy ||
        (origin ? c->helper_value_argument >= SHELL_DEP_MAX_TOKENS ||
                      model->helper_value_prefix.length
         : executable
             ? c->helper_path_argument || model->helper_path_prefix.length
         : wrapper_routes || wrapper_aux || wrapper_stdio_file ? false
         : last_marker || last_option ? c->helper_path_argument != 0
                                      : !c->helper_path_argument) ||
        !valid_constraint)
      return false;
    if (!marker.length)
      return !model->operand_prefix.length && !model->no_file.length;
    sg_effect_operand_model_t location = *model;
    location.helper_path_prefix = (sg_effect_operand_bytes_t){0};
    if (helper_glob_kind(c->kind)) {
      location.source_spelling = (sg_effect_operand_bytes_t){0};
      location.literal_fallback = (sg_effect_operand_bytes_t){0};
    }
    return valid_tail_marker_option(&location, marker);
  }
  if (c->kind == SG_EFFECT_COMMAND_ARGV_TAIL ||
      c->kind == SG_EFFECT_COMMAND_HELPER_KEY) {
    if (!c->owner_policy || !c->peer_policy)
      return false;
    sg_effect_operand_model_t location = *model;
    if (c->kind == SG_EFFECT_COMMAND_HELPER_KEY) {
      if (!c->helper_key_argument)
        return false;
      location.helper_key_prefix = (sg_effect_operand_bytes_t){0};
    }
    sg_effect_operand_bytes_t marker = {c->argument_marker,
                                        c->argument_marker_length};
    if (marker.length)
      return valid_operand_bytes(marker) &&
             valid_tail_marker_option(&location, marker);
    return !marker.data && !location.operand_prefix.length &&
           !location.no_file.length && !location.unresolved_prefix.length;
  }
  if (c->peer_policy)
    return false;
  if (scoped_path_tail_kind(c->kind) ||
      c->kind == SG_EFFECT_COMMAND_FILE_TAIL ||
      c->kind == SG_EFFECT_BACKGROUND_DECLARED_FILE_TAIL_IN_SCOPE) {
    bool path_ok =
        c->kind == SG_EFFECT_BACKGROUND_DECLARED_FILE_TAIL_IN_SCOPE
            ? valid_background_file_scope(c)
        : path_tail_fixed_root_union(c->kind)
            ? c->path && valid_path_root_frames(c->path, c->path_length)
        : c->kind == SG_EFFECT_COMMAND_PATH_TAIL_IN_TREE
            ? c->path && valid_path_components(c->path, c->path_length, true)
        : c->kind == SG_EFFECT_COMMAND_FILE_TAIL && c->path
            ? c->file_path_match == SG_EFFECT_PATH_EXACT &&
                  valid_path_components(c->path, c->path_length, false)
            : !c->path && !c->path_length;
    return c->owner_policy && path_ok &&
           (model->path_window_marker.length
                ? valid_tail_marker_option(model, model->path_window_marker)
                : plain_file_model(model));
  }
  if (c->kind == SG_EFFECT_COMMAND_LAST_MARKER_IS) {
    sg_effect_operand_bytes_t accept = model->accepting_marker;
    sg_effect_operand_bytes_t reject = model->rejecting_marker;
    sg_effect_operand_bytes_t fallback = {c->setting_value,
                                          c->setting_value_length};
    return c->owner_policy && !model->from_end && accept.length &&
           reject.length && !equal_operand_bytes(accept, reject) &&
           valid_operand_bytes(fallback);
  }
  if (c->kind == SG_EFFECT_COMMAND_MARKER_ABSENT) {
    return c->owner_policy && !c->path && !c->path_length && !model->from_end &&
           model->operand_prefix.length && !model->no_file.length;
  }
  if (c->kind == SG_EFFECT_COMMAND_LAST_OPTION_DECIMAL_RANGE) {
    sg_effect_operand_bytes_t option = model->setting_option;
    return c->owner_policy && !model->from_end && option.length &&
           valid_setting_alias(model) &&
           !memchr(option.data, '=', option.length) &&
           c->minimum_decimal <= c->maximum_decimal;
  }
  if (setting_set_kind(c->kind)) {
    sg_effect_operand_bytes_t values = {c->setting_value,
                                        c->setting_value_length};
    if (!model->operand_prefix.length ||
        (c->kind == SG_EFFECT_COMMAND_LAST_SHORT_OPTION_IN_SET &&
         !valid_short_setting_option(model->setting_option)))
      return false;
    bool option_model = c->kind == SG_EFFECT_COMMAND_LAST_OPTION_IN_SET
                            ? valid_setting_alias(model) &&
                                  !memchr(model->operand_prefix.data, '=',
                                          model->operand_prefix.length)
                            : !model->no_file.length;
    return c->owner_policy && !model->from_end && option_model &&
           valid_setting_set_with_empty(values,
                                        model->setting_empty_is_value &&
                                            !model->setting_allowed_prefixes);
  }
  if (c->kind == SG_EFFECT_COMMAND_LAST_SETTING_IS ||
      c->kind == SG_EFFECT_COMMAND_LAST_OPTION_VALUE_IS) {
    sg_effect_operand_bytes_t value = {c->setting_value,
                                       c->setting_value_length};
    return c->owner_policy && !model->from_end &&
           model->operand_prefix.length && !model->no_file.length &&
           (value.length || model->setting_empty_is_value) &&
           valid_operand_bytes(value);
  }
  if (env_workspace_operand_kind(c->kind) || env_workspace_tail_kind(c->kind))
    return valid_environment_selector(c) &&
           (!env_workspace_operand_kind(c->kind) || !model->no_file.length) &&
           (!env_workspace_tail_kind(c->kind) ||
            (model->path_window_marker.length
                 ? valid_tail_marker_option(model, model->path_window_marker)
                 : plain_file_model(model)));
  if (c->kind == SG_EFFECT_COMMAND_OCTAL_MODE_MASK)
    return c->owner_policy && !model->no_file.length &&
           c->allowed_mode_bits <= 07777u &&
           !(c->required_mode_bits & ~c->allowed_mode_bits);
  if (c->kind == SG_EFFECT_COMMAND_DECIMAL_IN_RANGE)
    return c->owner_policy && c->minimum_decimal <= c->maximum_decimal &&
           !model->no_file.length;
  if (source_field_bounds(c->kind)) {
    if (!c->owner_policy || c->minimum_fields > c->maximum_fields)
      return false;
    if (source_field_tail_kind(c->kind)) {
      if (c->kind == SG_EFFECT_COMMAND_SOURCE_TAIL_NO_GLOB_FALLBACK &&
          (!model->source_spelling.length ||
           (!model->literal_fallback.length &&
            !c->source_require_pathname_evidence) ||
           c->minimum_fields || c->maximum_fields))
        return false;
      sg_effect_operand_model_t layout = *model;
      layout.source_spelling = (sg_effect_operand_bytes_t){0};
      layout.literal_fallback = (sg_effect_operand_bytes_t){0};
      return plain_file_model(&layout) &&
             (!model->source_spelling.length ||
              valid_setting_set(model->source_spelling)) &&
             (!model->literal_fallback.length ||
              valid_setting_set(model->literal_fallback));
    }
    return !model->no_file.length &&
           (!model->literal_fallback.length || model->source_spelling.length);
  }
  if (literal_source_kind(c->kind) || protected_parameter_kind(c->kind)) {
    bool valid_selector =
        literal_source_kind(c->kind)
            ? !c->path && !c->path_length
            : valid_environment_name(c->protected_parameter,
                                     c->protected_parameter_length);
    return c->owner_policy && valid_selector &&
           (!source_tail_kind(c->kind) || !model->from_end) &&
           !model->file_prefix.length && !model->operand_prefix.length &&
           !model->no_file.length && !model->unresolved_prefix.length &&
           !model->source_spelling.length && !model->literal_fallback.length;
  }
  if (c->kind == SG_EFFECT_COMMAND_ARG_TAIL_NO_PREFIX) {
    if (!c->owner_policy || model->from_end || !model->operand_prefix.length ||
        model->no_file.length || model->unresolved_prefix.length)
      return false;
    sg_effect_operand_bytes_t marker = {c->argument_marker,
                                        c->argument_marker_length};
    if (!marker.length)
      return !marker.data;
    sg_effect_operand_model_t layout = *model;
    layout.operand_prefix = (sg_effect_operand_bytes_t){0};
    return valid_operand_bytes(marker) &&
           valid_tail_marker_option(&layout, marker);
  }
  if (c->kind == SG_EFFECT_COMMAND_ARG_TAIL_IS_DATA ||
      marked_data_kind(c->kind)) {
    sg_effect_operand_bytes_t marker = {c->argument_marker,
                                        c->argument_marker_length};
    return c->owner_policy && marker.length && valid_operand_bytes(marker) &&
           model->argument >= (marked_data_kind(c->kind) ? 1u : 2u) &&
           (c->kind != SG_EFFECT_COMMAND_ARG_IN_MARKED_TAIL ||
            ((c->marked_field_from_end ||
              c->marked_field_argument >=
                  model->argument + !model->window_positional_data) &&
             c->marked_field_argument < SHELL_DEP_MAX_TOKENS)) &&
           (marked_data_kind(c->kind) ? valid_tail_marker_option(model, marker)
                                      : plain_file_model(model));
  }
  if (c->kind == SG_EFFECT_COMMAND_ARG_IS_DATA) {
    sg_effect_operand_bytes_t marker = {c->argument_marker,
                                        c->argument_marker_length};
    return c->owner_policy && !model->no_file.length &&
           !model->unresolved_prefix.length && valid_operand_bytes(marker) &&
           (!marker.length != !model->operand_prefix.length);
  }
  if (c->kind == SG_EFFECT_COMMAND_KEY)
    return c->owner_policy && !c->path && !c->path_length &&
           (model->strip_key_suffix == (model->key_suffix.length != 0));
  if (destination_kind(c->kind))
    return c->owner_policy && c->destination_length && !model->no_file.length &&
           valid_operand_bytes((sg_effect_operand_bytes_t){
               c->destination, c->destination_length});
  if (c->kind == SG_EFFECT_COMMAND_DESCRIPTOR_FILE_IN_OPERAND_TREE)
    return c->owner_policy && !c->path && !c->path_length &&
           !model->no_file.length &&
           c->workspace_descriptor <
               SHELL_DEP_LAUNCH_FD_FIRST + SHELL_DEP_LAUNCH_FD_COUNT &&
           (!c->workspace_descriptor ? !c->required_output_file_modes
            : c->workspace_descriptor < SHELL_DEP_LAUNCH_FD_FIRST
                ? !(c->required_output_file_modes &
                    ~SHELL_DEP_LAUNCH_WRITE_FILE)
                : valid_auxiliary_open_modes(
                      c->workspace_auxiliary_open_modes));
  if (c->kind == SG_EFFECT_COMMAND_FILE_IN_CWD_TREE ||
      c->kind == SG_EFFECT_COMMAND_CWD_IN_OPERAND_TREE)
    return c->owner_policy && !model->no_file.length && !c->path &&
           !c->path_length;
  if (c->kind == SG_EFFECT_AUX_FD_FILE_IS_OPERAND)
    return c->owner_policy && !c->path && !c->path_length &&
           !model->no_file.length && c->auxiliary_descriptor &&
           valid_auxiliary_selector(c);
  if (c->kind == SG_EFFECT_COMMAND_OUTPUT_FILE_IS_OPERAND)
    return c->owner_policy && !c->path && !c->path_length &&
           !model->no_file.length &&
           !(c->required_output_file_modes & ~SHELL_DEP_LAUNCH_WRITE_FILE) &&
           (c->output_descriptor == 1 || c->output_descriptor == 2);
  if (c->kind == SG_EFFECT_COMMAND_STDIN_FILE_IS_OPERAND)
    return c->owner_policy && !c->path && !c->path_length &&
           !model->no_file.length;
  if (file_requirement_kind(c->kind) && !c->path)
    return false;
  if (c->kind == SG_EFFECT_COMMAND_FILE_OPERAND ||
      file_requirement_kind(c->kind))
    return c->owner_policy && !model->no_file.length &&
           (c->path ? valid_path_components(c->path, c->path_length,
                                            c->kind ==
                                                SG_EFFECT_COMMAND_FILE_IN_TREE)
                    : !c->path_length);
  if (c->kind == SG_EFFECT_PERMISSION_TARGET_TAIL)
    return c->owner_policy && c->path &&
           (model->path_window_marker.length
                ? valid_tail_marker_option(model, model->path_window_marker)
                : plain_file_model(model)) &&
           (lexical_tree_union_mode(scope_path_match(c))
                ? valid_path_root_frames(c->path, c->path_length)
                : c->file_path_match <= SG_EFFECT_PATH_OUTSIDE_TREE &&
                      valid_path_components(c->path, c->path_length,
                                            c->file_path_match !=
                                                SG_EFFECT_PATH_EXACT));
  return valid_file_scope(c);
}

static bool valid_clause(const sg_effect_clause_t *c) {
  if (c->source_require_pathname_evidence &&
      ((c->kind != SG_EFFECT_COMMAND_SOURCE_TAIL_NO_GLOB_FALLBACK &&
        c->kind != SG_EFFECT_COMMAND_HELPER_TAIL_NO_GLOB_FALLBACK) ||
       !c->operand_model || c->operand_model->literal_fallback.length))
    return false;
  if (c->count_only_pathname_matches &&
      (!(helper_field_cardinality(c->kind) ||
         (source_field_bounds(c->kind) &&
          c->kind != SG_EFFECT_COMMAND_SOURCE_TAIL_NO_GLOB_FALLBACK)) ||
       !c->operand_model || c->operand_model->literal_fallback.length))
    return false;
  if ((c->source_footer_fields && !helper_glob_kind(c->kind) &&
       (!source_field_bounds(c->kind) || !c->operand_model ||
        !c->operand_model->data_window_marker.length)) ||
      c->source_footer_fields >= SHELL_DEP_MAX_TOKENS ||
      (c->source_require_occurrence && !helper_glob_kind(c->kind) &&
       !source_field_bounds(c->kind)))
    return false;
  if (c->helper_source_positional_tail &&
      (!helper_glob_kind(c->kind) || !c->operand_model ||
       c->operand_model->helper_data_marker.length ||
       c->operand_model->helper_data_window_offset ||
       c->operand_model->helper_data_stop_at_operand ||
       c->operand_model->helper_data_short_option_clusters ||
       c->operand_model->helper_data_positional ||
       c->operand_model->helper_data_stop_at_double_dash))
    return false;
  if (pipeline_open_stage_kind(c->kind)) {
    sg_effect_path_match_t mode = scope_path_match(c);
    bool redirect_only = c->kind == SG_EFFECT_PIPE_REDIRECT_STAGE;
    return (redirect_only ? !c->owner_policy
                          : c->path || c->path_open_modes ||
                                c->pipeline_open_descriptor_plus_one) &&
           c->pipeline_open_descriptor_plus_one <= SHELL_DEP_FD_MAX + 1u &&
           !c->peer_policy && !c->operand_model && !c->cpu_soft_equals_hard &&
           !c->resource_hard_limit &&
           !(c->path_open_modes & ~OPEN_BUDGET_MODES) &&
           mode <= SG_EFFECT_PATH_OUTSIDE_TREE &&
           (c->setup_path_at_open_cwd
                ? valid_relative_setup_path(c->path, c->path_length)
            : c->path ? valid_path_components(c->path, c->path_length, true)
                      : !c->path_length && mode == SG_EFFECT_PATH_EXACT);
  }
  if (c->cpu_soft_equals_hard && c->kind != SG_EFFECT_COMMAND_CPU_SOFT_LIMIT)
    return false;
  if (c->kind == SG_EFFECT_COMMAND_EDITOR_OPTION_STATE) {
    return c->owner_policy && c->editor_option_required &&
           shell_editor_valid_request(c->editor_option_required) &&
           !c->editor_option_scope && !c->editor_option_return_mask &&
           !c->editor_option_requires_change && !c->path && !c->path_length &&
           !c->operand_model && !c->peer_policy;
  }
  if (c->kind == SG_EFFECT_EDITOR_OPTION_WRITE) {
    return c->editor_option_scope <= SG_EFFECT_EDITOR_SCOPE_ALL &&
           !(c->editor_option_return_mask & ~SHELL_STATUS_EITHER) &&
           c->editor_option_writes &&
           !(c->editor_option_writes & ~SHELL_EDITOR_WRITE_ALL) && !c->path &&
           !c->path_length && !c->operand_model && !c->peer_policy;
  }
  if ((c->path_tail_strict || c->maximum_path_tail_depth) &&
      (c->kind == SG_EFFECT_COMMAND_PATH_TAIL_OUTSIDE_TREES ||
       c->kind == SG_EFFECT_COMMAND_HELPER_FILE_TAIL_OUTSIDE_TREES ||
       c->kind == SG_EFFECT_COMMAND_HELPER_FILE_TAIL_OUTSIDE_ENV_PATH_LIST ||
       (!scoped_path_tail_kind(c->kind) &&
        c->kind != SG_EFFECT_COMMAND_FILE_TAIL_IN_ENV_TREE &&
        c->kind != SG_EFFECT_COMMAND_FILE_TAIL_IN_ENV_PATH_LIST &&
        !helper_workspace_tail_kind(c->kind) &&
        !helper_file_tail_kind(c->kind))))
    return false;
  if (c->marked_field_from_end &&
      c->kind != SG_EFFECT_COMMAND_ARG_IN_MARKED_TAIL &&
      !helper_glob_kind(c->kind))
    return false;
  if (auxiliary_pipe_scope_kind(c->kind))
    return c->peer_policy &&
           (receiving_pipe_scope_kind(c->kind) ? c->owner_policy != NULL
                                               : !c->owner_policy) &&
           !c->path && !c->path_length && !c->operand_model &&
           !c->required_umask && !c->inherited_output_destinations &&
           c->pipe_producer_descriptor <= 2u &&
           c->pipe_receiver_descriptor >= 3u &&
           c->pipe_receiver_descriptor <= SHELL_DEP_FD_MAX;
  if (c->pipe_receiver_descriptor)
    return false;
  unsigned output_lane = nonpipe_output_lane(c->kind);
  if (c->inherited_output_destinations &&
      (output_lane == NONPIPE_OUTPUT_ABSENT || !(output_lane & 1u) ||
       (c->inherited_output_destinations & ~((1u << 10u) - 1u))))
    return false;
  if (c->resource_hard_limit &&
      (!soft_limit_kind(c->kind) ||
       soft_limit_resource(c->kind) == SHELL_FLOW_SOFT_LIMIT_FSIZE ||
       soft_limit_resource(c->kind) == SHELL_FLOW_SOFT_LIMIT_NOFILE))
    return false;
  if (c->kind == SG_EFFECT_COMMAND_PIPELINE_COMPLETION) {
    if (c->required_umask)
      return false;
    if (!c->operand_model)
      return c->owner_policy && !c->peer_policy && !c->path && !c->path_length;
    sg_effect_clause_t helper = *c;
    helper.kind = SG_EFFECT_COMMAND_ARGV_TAIL;
    return valid_clause(&helper);
  }
  if (file_observation_kind(c->kind)) {
    bool comparison = c->kind == SG_EFFECT_FILE_COMPARISON_RESULT;
    const uint32_t known =
        comparison
            ? SHELL_FILE_COMPARE_NEWER | SHELL_FILE_COMPARE_OLDER |
                  SHELL_FILE_COMPARE_SAME
            : ((uint32_t)SHELL_DEP_EDGE_FLAG_FILE_TEST_MODIFIED_SINCE_READ
               << 1u) -
                  SHELL_DEP_EDGE_FLAG_FILE_TEST_EXISTS;
    uint32_t flag = c->file_predicate_flag;
    return flag && !(flag & (flag - 1u)) && !(flag & ~known) &&
           !c->owner_policy && !c->peer_policy && !c->operand_model &&
           (comparison
                ? c->path &&
                      (c->setup_path_at_open_cwd
                           ? valid_relative_setup_path(c->path, c->path_length)
                           : valid_path_components(c->path, c->path_length,
                                                   false))
                : !c->path && !c->path_length && !c->setup_path_at_open_cwd);
  }
  if (passive_pipeline_body_kind(c->kind))
    return !c->owner_policy && !c->peer_policy && !c->operand_model &&
           !c->path && !c->path_length && !c->required_umask;
  if (c->setup_path_at_open_cwd && !setup_attribute_kind(c->kind) &&
      !direct_open_scope_kind(c->kind) &&
      c->kind != SG_EFFECT_BACKGROUND_OPEN_IN_SCOPE &&
      c->kind != SG_EFFECT_BACKGROUND_DECLARED_FILE_TAIL_IN_SCOPE &&
      !auxiliary_route_binding_kind(c->kind) &&
      !(launch_tree_union_kind(c->kind) && c->launch_root_union) &&
      !stdio_file_disjoint_kind(c->kind))
    return false;
  if (c->workspace_root_precedence && !env_workspace_kind(c->kind))
    return false;
  if (c->relative_environment_root && !env_workspace_kind(c->kind) &&
      !launch_tree_union_kind(c->kind))
    return false;
  if (c->operand_model)
    return operand_kind(c->kind) && valid_operand_clause(c, c->operand_model);
  if (operand_kind(c->kind))
    return false;
  if (pipe_kind(c->kind))
    return !c->path && !c->path_length;
  if (output_lane != NONPIPE_OUTPUT_ABSENT && (output_lane & 1u))
    return !c->path && !c->path_length && !c->peer_policy;
  if (c->kind == SG_EFFECT_COMMAND_STDIN_PIPE_FROM)
    return c->owner_policy && c->peer_policy && !c->path && !c->path_length &&
           !c->required_umask && c->pipe_producer_descriptor <= 2;
  if (c->peer_policy)
    return false;
  if (c->kind == SG_EFFECT_COMMAND_ENV_PRECEDENCE ||
      c->kind == SG_EFFECT_COMMAND_ENV_PRECEDENCE_KEEP_EMPTY)
    return c->owner_policy && !c->required_umask &&
           valid_env_profile(c->environment_precedence,
                             c->environment_precedence_length);
  if (effective_env_profile_kind(c->kind) || setting_env_default_kind(c->kind))
    return c->owner_policy && !c->required_umask &&
           valid_effective_env_profile(
               c->environment_precedence, c->environment_precedence_length,
               c->kind == SG_EFFECT_COMMAND_ENV_EFFECTIVE_PRECEDENCE_IN_SET,
               setting_env_default_kind(c->kind));
  if (cwd_env_path_list_kind(c->kind))
    return c->owner_policy &&
           valid_environment_name(c->environment_name,
                                  c->environment_name_length);
  if (env_path_list_kind(c->kind)) {
    const char *name = c->environment_assignment;
    size_t length = c->environment_assignment_length;
    if (!c->owner_policy || !valid_env_assignment(name, length))
      return false;
    const char *root = (const char *)memchr(name, '=', length) + 1u;
    size_t root_length = length - (size_t)(root - name);
    return c->kind == SG_EFFECT_COMMAND_ENV_PATH_LIST_IN_TREES
               ? valid_path_root_frames(root, root_length)
               : valid_path_components(root, root_length, true);
  }
  if (env_literal_kind(c->kind))
    return c->owner_policy &&
           valid_env_assignment(c->environment_assignment,
                                c->environment_assignment_length);
  if (c->kind == SG_EFFECT_COMMAND_ENV_PREFIX || env_absence_kind(c->kind) ||
      env_workspace_kind(c->kind))
    return valid_environment_selector(c);
  if (umask_kind(c->kind)) {
    uint16_t mask = c->required_umask | c->forbidden_umask;
    if (!mask || mask > SHELL_DEP_UMASK_BITS ||
        (c->required_umask & c->forbidden_umask))
      return false;
    return c->kind == SG_EFFECT_COMMAND_UMASK
               ? c->owner_policy && !c->path && !c->path_length
               : valid_setup_path_scope(c);
  }
  if (setup_limit_kind(c->kind))
    return c->minimum_setup_soft_limit <= c->maximum_soft_limit &&
           c->maximum_soft_limit <= SHELL_DEP_SOFT_LIMIT_MAX &&
           valid_setup_path_scope(c);
  if (c->kind == SG_EFFECT_BACKGROUND_OPEN_IN_SCOPE)
    return c->owner_policy && !(c->path_open_modes & ~OPEN_BUDGET_MODES) &&
           valid_background_file_scope(c);
  if (cwd_tree_union_kind(c->kind))
    return c->path && valid_path_root_frames(c->path, c->path_length);
  if (cwd_tree_kind(c->kind))
    return c->path && valid_path_components(c->path, c->path_length, true);
  if (launch_file_kind(c->kind)) {
    bool path_ok = c->path
                       ? valid_path_components(c->path, c->path_length,
                                               launch_file_tree_kind(c->kind))
                       : (launch_file_requirement_kind(c->kind) ||
                          c->kind == SG_EFFECT_AUX_FD_FILE_SLOT) &&
                             !c->path_length;
    bool count = auxiliary_file_count_kind(c->kind);
    return path_ok &&
           ((!launch_file_requirement_kind(c->kind) &&
             c->kind != SG_EFFECT_AUX_FD_FILE_SLOT) ||
            c->owner_policy) &&
           (!count ||
            (c->minimum_auxiliary_files <= c->maximum_auxiliary_files &&
             c->maximum_auxiliary_files <= SHELL_DEP_LAUNCH_FD_COUNT)) &&
           valid_auxiliary_selector(c);
  }
  if (cwd_kind(c->kind))
    return c->path && valid_path(c->path, c->path_length);
  if (c->kind == SG_EFFECT_COMMAND || c->kind == SG_EFFECT_ASYNC_COMMAND)
    return !c->path && !c->path_length;
  if (c->kind == SG_EFFECT_COMMAND_EXPLICIT_EXECUTABLE_PATH_IN_TREES)
    return c->owner_policy && c->path &&
           valid_path_root_frames(c->path, c->path_length);
  if (executable_path_kind(c->kind))
    return c->owner_policy && c->path &&
           valid_path_components(c->path, c->path_length, true);
  if (soft_limit_kind(c->kind))
    return c->owner_policy && !c->path &&
           c->minimum_soft_limit <= c->maximum_soft_limit &&
           c->maximum_soft_limit <= SHELL_DEP_SOFT_LIMIT_MAX;
  if (stdio_file_disjoint_kind(c->kind))
    return c->owner_policy &&
           (c->kind == SG_EFFECT_COMMAND_STDOUT_STDERR_FILES_DISTINCT
                ? !c->output_descriptor
                : c->output_descriptor == 1 || c->output_descriptor == 2) &&
           (c->scope_path_at_command_cwd
                ? valid_relative_setup_path(c->path, c->path_length)
            : c->path ? valid_path_components(c->path, c->path_length, true)
                      : !c->path_length);
  if (c->kind == SG_EFFECT_AUX_FD_FILES_PAIRWISE_DISTINCT)
    return c->owner_policy && !c->path && !c->path_length &&
           !c->auxiliary_descriptor && !c->auxiliary_peer_descriptor &&
           valid_auxiliary_selector(c);
  if (auxiliary_disjoint_kind(c->kind)) {
    uint8_t fd = c->auxiliary_peer_descriptor;
    bool valid_peer =
        c->kind == SG_EFFECT_AUX_FD_STDIO_FILES_DISTINCT
            ? fd <= 2u
            : fd >= SHELL_DEP_LAUNCH_FD_FIRST &&
                  fd < SHELL_DEP_LAUNCH_FD_FIRST + SHELL_DEP_LAUNCH_FD_COUNT &&
                  fd != c->auxiliary_descriptor;
    return c->owner_policy && !c->path && !c->path_length && valid_peer &&
           valid_auxiliary_selector(c);
  }
  if (c->kind == SG_EFFECT_COMMAND_OUTPUT_ROUTES)
    return c->owner_policy && !c->path && !c->path_length &&
           (c->output_descriptor == 1 || c->output_descriptor == 2) &&
           c->allowed_output_routes &&
           !(c->allowed_output_routes & ~(SHELL_DEP_LAUNCH_WRITE_EXPLICIT |
                                          SHELL_DEP_LAUNCH_WRITE_INHERITED));
  if (c->kind == SG_EFFECT_COMMAND_OUTPUT_FILE_MODE_IN_TREE_OR_ROUTES)
    return c->owner_policy &&
           (c->output_descriptor == 1 || c->output_descriptor == 2) &&
           c->scoped_output_file_modes &&
           !(c->scoped_output_file_modes & ~SHELL_DEP_LAUNCH_WRITE_FILE) &&
           c->allowed_nonfile_output_routes &&
           !(c->allowed_nonfile_output_routes &
             ~(SHELL_DEP_LAUNCH_WRITE_PIPE | SHELL_DEP_LAUNCH_WRITE_CLOSED |
               SHELL_DEP_LAUNCH_WRITE_NONE)) &&
           (c->launch_root_union || c->path ? valid_launch_tree_scope(c)
                                            : !c->path_length);
  if (c->kind == SG_EFFECT_COMMAND_OUTPUT_FILE_MODE_IN_TREE)
    return c->owner_policy &&
           (c->output_descriptor == 1 || c->output_descriptor == 2) &&
           c->required_output_file_modes &&
           !(c->required_output_file_modes & ~SHELL_DEP_LAUNCH_WRITE_FILE) &&
           (c->launch_root_union || c->path ? valid_launch_tree_scope(c)
                                            : !c->path_length);
  if (launch_output_append_kind(c->kind))
    return c->owner_policy &&
           (c->output_descriptor == 1 || c->output_descriptor == 2) &&
           (c->path ? valid_path_components(
                          c->path, c->path_length,
                          c->kind == SG_EFFECT_COMMAND_OUTPUT_APPEND_IN_TREE)
                    : !c->path_length);
  if (launch_cwd_file_kind(c->kind))
    return c->owner_policy && !c->path && !c->path_length &&
           (c->kind == SG_EFFECT_COMMAND_STDIN_FILE_IN_CWD_TREE ||
            c->output_descriptor == 1 || c->output_descriptor == 2);
  if ((c->kind == SG_EFFECT_COMMAND_STDIN_FILE_IN_TREE ||
       c->kind == SG_EFFECT_COMMAND_OUTPUT_FILE_IN_TREE) &&
      c->launch_root_union)
    return c->owner_policy && valid_launch_tree_scope(c) &&
           (c->kind == SG_EFFECT_COMMAND_STDIN_FILE_IN_TREE ||
            c->output_descriptor == 1 || c->output_descriptor == 2);
  if (c->kind == SG_EFFECT_COMMAND_OUTPUT_FILE_IN_TREE)
    return c->owner_policy &&
           (c->output_descriptor == 1 || c->output_descriptor == 2) &&
           c->path && valid_path_components(c->path, c->path_length, true);
  if (auxiliary_route_binding_kind(c->kind))
    return c->owner_policy && c->auxiliary_descriptor &&
           valid_auxiliary_selector(c) && c->path &&
           (c->scope_path_at_command_cwd
                ? valid_relative_setup_path(c->path, c->path_length)
                : valid_path_components(c->path, c->path_length, true));
  if (c->kind == SG_EFFECT_COMMAND_STDIN_FILE_IN_TREE)
    return c->owner_policy && c->path &&
           valid_path_components(c->path, c->path_length, true);
  if (c->kind == SG_EFFECT_COMMAND_STDIN_FILE_IN_TREE_OR_ROUTES)
    return c->owner_policy && valid_launch_tree_scope(c) &&
           c->allowed_stdin_routes &&
           !(c->allowed_stdin_routes &
             ~(SHELL_DEP_LAUNCH_STDIN_DOCUMENT | SHELL_DEP_LAUNCH_STDIN_PIPE |
               SHELL_DEP_LAUNCH_STDIN_NULL | SHELL_DEP_LAUNCH_STDIN_NO_READ));
  if (c->kind == SG_EFFECT_COMMAND_STDIN_ROUTES)
    return c->owner_policy && !c->path && !c->path_length &&
           c->allowed_stdin_routes &&
           !(c->allowed_stdin_routes & ~(SHELL_DEP_LAUNCH_STDIN_EXPLICIT |
                                         SHELL_DEP_LAUNCH_STDIN_INHERITED |
                                         SHELL_DEP_LAUNCH_STDIN_NO_READ));
  if (c->kind == SG_EFFECT_INHERITED_STDIN ||
      c->kind == SG_EFFECT_COMMAND_STDIN_EXPLICIT ||
      c->kind == SG_EFFECT_COMMAND_OUTPUTS_SEPARATE)
    return c->owner_policy && !c->path && !c->path_length;
  return valid_file_scope(c);
}

/* A no-join unary rule has no second selector or borrowed model. */
static SHELL_NONNULL(1) bool unary_effect_rule(const sg_effect_rule_t *r) {
  return !r->join && r->second.kind == SG_EFFECT_NONE && !r->second.path &&
         !r->second.path_length && !r->second.required_umask &&
         !r->second.owner_policy && !r->second.peer_policy &&
         !r->second.operand_model;
}

/* Operand projections in these obligations must bind the same lexical
 * key. Validation of the clauses themselves is separate. */
static SHELL_NONNULL(1,
                     2) bool same_required_path(const sg_effect_clause_t *a,
                                                const sg_effect_clause_t *b) {
  return a->path && b->path && a->path_length == b->path_length &&
         !memcmp(a->path, b->path, a->path_length);
}

_Static_assert(SG_EFFECT_MAX_ATTEMPTS == SHELL_FLOW_MAX_ATTEMPT_LIMIT,
               "effect and flow attempt bounds");

static bool fresh_file_action(sg_effect_action_t action) {
  return action == SG_EFFECT_REQUIRE_FRESH_FILE ||
         action == SG_EFFECT_REQUIRE_FRESH_FILE_CAPTURED;
}

static bool prior_return_action(sg_effect_action_t action) {
  return action == SG_EFFECT_REQUIRE_PRIOR_SUCCESS ||
         action == SG_EFFECT_REQUIRE_PRIOR_FAILURE ||
         action == SG_EFFECT_REQUIRE_PRIOR_RETURN;
}

/* Both batch relations use sparse invocation observations. Freshness
 * gives producer attempts and captured output setup a separate stale lane;
 * a prior return considers only policy-declared invalidating effects. */
static SHELL_NONNULL(1) bool batch_invocation_verification(
    const sg_effect_rule_t *r) {
  bool fresh = r->action == SG_EFFECT_REQUIRE_FRESH_FILE_CAPTURED;
  if (!fresh && !prior_return_action(r->action))
    return false;
  bool tail_reset =
      r->invalidator && r->invalidator->kind == SG_EFFECT_COMMAND_FILE_TAIL;
  return r->first.kind == SG_EFFECT_COMMAND_FILE_TAIL ||
         ((r->second.kind == SG_EFFECT_COMMAND_FILE_TAIL || tail_reset) &&
          ((r->first.kind == SG_EFFECT_COMMAND_FILE_OPERAND &&
            !r->first.path) ||
           launch_input_binding_kind(r->first.kind) ||
           auxiliary_route_binding_kind(r->first.kind) ||
           (!fresh && launch_output_binding_kind(r->first.kind))));
}

static SHELL_NONNULL(1) bool exact_open_scope(
    const sg_effect_clause_t *clause) {
  return clause->path && scope_path_match(clause) == SG_EFFECT_PATH_EXACT;
}

static bool creator_cleanup_action(sg_effect_action_t action) {
  return action == SG_EFFECT_REQUIRE_CLEANUP_ATTEMPT ||
         action == SG_EFFECT_REQUIRE_CLEANUP_AFTER_CREATOR_RETURN ||
         action == SG_EFFECT_REQUIRE_CLEANUP_AFTER_CREATOR_FAILURE;
}

static bool background_output_action(sg_effect_action_t action) {
  return action == SG_EFFECT_REQUIRE_DISJOINT_BACKGROUND_OUTPUTS ||
         action == SG_EFFECT_REQUIRE_DISJOINT_BACKGROUND_OUTPUTS_CAPTURED ||
         action == SG_EFFECT_REQUIRE_DISJOINT_BACKGROUND_PATH_ACCESS ||
         action == SG_EFFECT_REQUIRE_DISJOINT_BACKGROUND_DECLARED_ACCESS ||
         action == SG_EFFECT_REQUIRE_DISJOINT_BACKGROUND_CAPTURED_READS ||
         action == SG_EFFECT_REQUIRE_DISJOINT_BACKGROUND_CAPTURED_WRITES ||
         action == SG_EFFECT_REQUIRE_DISJOINT_BACKGROUND_CAPTURED_ACCESS;
}

static uint8_t background_open_captures(sg_effect_action_t action) {
  if (action == SG_EFFECT_REQUIRE_DISJOINT_BACKGROUND_PATH_ACCESS ||
      action == SG_EFFECT_REQUIRE_DISJOINT_BACKGROUND_CAPTURED_ACCESS)
    return SG_CAPTURE_INPUT_OPENS | SG_CAPTURE_OUTPUT_OPENS;
  if (action == SG_EFFECT_REQUIRE_DISJOINT_BACKGROUND_CAPTURED_READS)
    return SG_CAPTURE_INPUT_OPENS;
  return (action == SG_EFFECT_REQUIRE_DISJOINT_BACKGROUND_OUTPUTS_CAPTURED ||
          action == SG_EFFECT_REQUIRE_DISJOINT_BACKGROUND_CAPTURED_WRITES)
             ? SG_CAPTURE_OUTPUT_OPENS
             : 0;
}

static bool operand_root_relation(sg_effect_action_t action) {
  return action == SG_EFFECT_REQUIRE_FILE_OPERAND_BELOW_ROOT ||
         action == SG_EFFECT_DENY_IF_FILE_OPERAND_NOT_BELOW_ROOT;
}

static bool command_route_exclusion(sg_effect_action_t action) {
  return action == SG_EFFECT_REQUIRE_DISJOINT_COMMAND_ROUTES ||
         action == SG_EFFECT_DENY_IF_SHARED_COMMAND_ROUTE;
}

static bool route_exclusion_proof_only(sg_effect_action_t action) {
  return action == SG_EFFECT_DENY_IF_SHARED_COMMAND_ROUTE ||
         action == SG_EFFECT_DENY_IF_SHARED_KEY_ROUTE;
}

static bool key_operand_relation(sg_effect_action_t action) {
  return action == SG_EFFECT_REQUIRE_EQUAL_COMMAND_KEYS ||
         action == SG_EFFECT_DENY_IF_COMMAND_KEYS_DIFFER;
}

static bool operand_pair_requirement(sg_effect_action_t action) {
  return action == SG_EFFECT_REQUIRE_DISTINCT_FILE_OPERANDS ||
         action == SG_EFFECT_REQUIRE_SIBLING_FILE_OPERANDS ||
         action == SG_EFFECT_REQUIRE_MATCHING_RELATIVE_FILE_OPERANDS ||
         operand_root_relation(action) || key_operand_relation(action);
}

static bool pipe_env_literal_action(sg_effect_action_t action) {
  return action == SG_EFFECT_REQUIRE_PIPE_ENV_LITERAL ||
         action == SG_EFFECT_DENY_IF_PIPE_ENV_LITERAL_MISMATCH;
}

static SHELL_NONNULL(1) bool pipe_env_precedence_rule(
    const sg_effect_rule_t *rule) {
  return rule->action == SG_EFFECT_REQUIRE_PIPE_ENV_PRECEDENCE ||
         (rule->action == SG_EFFECT_DENY_IF_PIPE_ENV_INCOMPATIBLE &&
          rule->first.kind == SG_EFFECT_COMMAND_ENV_PRECEDENCE);
}

/* Each role keeps an independent order. Only distinct names consume
 * inherited-state rows or prefix-census storage. */
static SHELL_NONNULL(1, 3) size_t
    distinct_pipe_profile_names(const sg_effect_operand_bytes_t *left,
                                size_t count_left,
                                const sg_effect_operand_bytes_t *right,
                                size_t count_right) {
  size_t unique = count_left;
  for (size_t j = 0; j < count_right; ++j) {
    size_t i = 0;
    while (i < count_left && !equal_operand_bytes(left[i], right[j]))
      ++i;
    unique += i == count_left;
  }
  return unique;
}

static bool pipe_env_equality_action(sg_effect_action_t action) {
  return action == SG_EFFECT_REQUIRE_PIPE_ENV_EQUAL ||
         action == SG_EFFECT_DENY_IF_PIPE_ENV_INCOMPATIBLE;
}

static bool direct_pipe_output_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_PIPE_STDOUT_TO_STDIN ||
         kind == SG_EFFECT_PIPE_STDERR_TO_STDIN;
}

static bool environment_pipe_kind(sg_effect_kind_t kind) {
  return direct_pipe_output_kind(kind) ||
         kind == SG_EFFECT_COMMAND_STDIN_PIPE_FROM;
}

/* A receiver scope selects which producer descriptor feeds fd 0.
 * A producer scope names the descriptor lane directly. */
static SHELL_NONNULL(1) unsigned policy_pipe_output_lane(
    const sg_effect_clause_t *scope) {
  return scope->kind == SG_EFFECT_COMMAND_STDIN_PIPE_FROM
             ? scope->pipe_producer_descriptor == 2
             : scope->kind == SG_EFFECT_PIPE_STDERR_TO_STDIN;
}

static bool environment_pipe_subject_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_ENV_ABSENT || env_literal_kind(kind) ||
         effective_env_profile_kind(kind) || env_workspace_kind(kind);
}

static bool origin_scope_action(const sg_effect_rule_t *rule) {
  sg_effect_kind_t origin = rule->first.kind;
  return (protected_parameter_kind(origin) || literal_source_kind(origin)) &&
         (rule->action == SG_EFFECT_REQUIRE ||
          rule->action == SG_EFFECT_DENY_IF);
}

static bool origin_file_operand_scope_kind(sg_effect_kind_t kind) {
  return operand_file_binding_kind(kind) ||
         kind == SG_EFFECT_COMMAND_STDIO_FILE_IN_OPERAND_TREE;
}

static bool origin_binding_scope_rule(const sg_effect_rule_t *rule) {
  return origin_scope_action(rule) &&
         (route_binding_kind(rule->second.kind) ||
          origin_file_operand_scope_kind(rule->second.kind) ||
          launch_output_mode_tree_kind(rule->second.kind) ||
          rule->second.kind == SG_EFFECT_COMMAND_OUTPUT_ROUTES ||
          rule->second.kind == SG_EFFECT_COMMAND_STDIN_ROUTES);
}

static SHELL_NONNULL(1) bool helper_environment_scope_rule(
    const sg_effect_rule_t *rule) {
  return rule->second.kind == SG_EFFECT_COMMAND_ARGV_TAIL &&
         (rule->first.kind == SG_EFFECT_COMMAND_ENV_ABSENT ||
          rule->first.kind == SG_EFFECT_COMMAND_ENV_EFFECTIVE_LITERAL);
}

static SHELL_NONNULL(1) bool helper_launch_limit_scope_rule(
    const sg_effect_rule_t *rule) {
  return rule->second.kind == SG_EFFECT_COMMAND_ARGV_TAIL &&
         soft_limit_kind(rule->first.kind);
}

static SHELL_NONNULL(1) bool helper_launch_umask_scope_rule(
    const sg_effect_rule_t *rule) {
  return rule->first.kind == SG_EFFECT_COMMAND_UMASK &&
         rule->second.kind == SG_EFFECT_COMMAND_ARGV_TAIL;
}

static SHELL_NONNULL(1) bool valid_helper_launch_scope(
    const sg_effect_rule_t *rule) {
  return (rule->action == SG_EFFECT_REQUIRE ||
          rule->action == SG_EFFECT_DENY_IF) &&
         rule->join == SG_EFFECT_JOIN_OWNER &&
         rule->first.owner_policy == rule->second.owner_policy &&
         valid_clause(&rule->second);
}

static bool origin_data_position_rule(const sg_effect_rule_t *rule) {
  sg_effect_kind_t origin = rule->first.kind;
  sg_effect_kind_t placement = rule->second.kind;
  bool direct = origin == SG_EFFECT_COMMAND_ARG_NO_PROTECTED_PARAMETER ||
                origin == SG_EFFECT_COMMAND_ARG_SOURCE_LITERAL;
  bool helper = origin == SG_EFFECT_COMMAND_HELPER_NO_PROTECTED_PARAMETER ||
                origin == SG_EFFECT_COMMAND_HELPER_ARG_SOURCE_LITERAL;
  return (rule->action == SG_EFFECT_REQUIRE ||
          rule->action == SG_EFFECT_DENY_IF) &&
         ((direct && placement == SG_EFFECT_COMMAND_ARG_IN_MARKED_TAIL) ||
          (helper && placement == SG_EFFECT_COMMAND_HELPER_ARG_IN_MARKED_TAIL));
}

/* The permission proof and source proof must address one admitted helper.
 * Ignore only the independent helper-local window used to grade placement. */
static SHELL_NONNULL(1, 2) bool same_outer_helper_window(
    const sg_effect_operand_model_t *a, const sg_effect_operand_model_t *b) {
  return a->argument == b->argument && a->from_end == b->from_end &&
         a->window_short_option_clusters == b->window_short_option_clusters &&
         a->window_stop_at_double_dash == b->window_stop_at_double_dash &&
         equal_operand_bytes(a->helper_window_marker,
                             b->helper_window_marker) &&
         equal_operand_bytes(a->window_value_options,
                             b->window_value_options) &&
         equal_operand_bytes(a->operand_prefix, b->operand_prefix) &&
         equal_operand_bytes(a->no_file, b->no_file);
}

static bool scoped_origin_rule(const sg_effect_rule_t *rule) {
  return origin_scope_action(rule) &&
         (environment_pipe_kind(rule->second.kind) ||
          nonpipe_output_kind(rule->second.kind) ||
          auxiliary_pipe_scope_kind(rule->second.kind)) &&
         rule->join == SG_EFFECT_JOIN_OWNER;
}

static SHELL_NONNULL(1) bool combined_open_budget(const sg_effect_rule_t *r) {
  return open_budget_action(r->action) &&
         (pathname_budget_kind(r->first.kind) ||
          r->first.kind == SG_EFFECT_INPUT_OPEN ||
          r->first.kind == SG_EFFECT_OUTPUT_OPEN ||
          r->first.kind == SG_EFFECT_OUTPUT_OPEN_NONAPPEND);
}

static bool route_exclusion_action(sg_effect_action_t action) {
  return command_route_exclusion(action) ||
         action == SG_EFFECT_REQUIRE_NO_SHARED_KEY_ROUTE ||
         action == SG_EFFECT_DENY_IF_SHARED_KEY_ROUTE;
}

static SHELL_NONNULL(1) bool relative_helper_key(
    const sg_effect_clause_t *clause) {
  return clause->kind == SG_EFFECT_COMMAND_HELPER_KEY &&
         clause->operand_model &&
         clause->operand_model->helper_file_relative_to_invocation;
}

static SHELL_NONNULL(1) bool lexical_absolute_route_key(
    const sg_effect_clause_t *clause) {
  return command_byte_key_kind(clause->kind) && clause->operand_model &&
         clause->operand_model->lexical_absolute_route_key;
}

/* Only independently admitted helper scopes may explicitly adopt the
 * invocation directory for a relative route key. */
static SHELL_NONNULL(1) bool relative_nonroute_helper_key(
    const sg_effect_clause_t *clause) {
  return relative_helper_key(clause) &&
         !clause->operand_model->route_key_relative_to_invocation;
}

static bool valid_rule(const sg_effect_rule_t *r) {
  bool lexical_key = lexical_absolute_route_key(&r->first);
  if ((command_byte_key_kind(r->first.kind) &&
       command_byte_key_kind(r->second.kind) &&
       lexical_key != lexical_absolute_route_key(&r->second)) ||
      (r->invalidator && command_byte_key_kind(r->invalidator->kind) &&
       lexical_key != lexical_absolute_route_key(r->invalidator)))
    return false;
  if ((lexical_key || lexical_absolute_route_key(&r->second)) &&
      (key_operand_relation(r->action) ||
       r->action == SG_EFFECT_REQUIRE_DISJOINT_BACKGROUND_DECLARED_ACCESS ||
       r->action == SG_EFFECT_REQUIRE_DISJOINT_BACKGROUND_CAPTURED_READS ||
       r->action == SG_EFFECT_REQUIRE_DISJOINT_BACKGROUND_CAPTURED_WRITES))
    return false;

  bool relative_writer = relative_nonroute_helper_key(&r->first);
  bool relative_reader = relative_nonroute_helper_key(&r->second);
  bool relative_pair =
      r->command_keys_at_invocation_cwd && key_operand_relation(r->action);
  if ((relative_writer && !relative_pair &&
       r->action != SG_EFFECT_REQUIRE_DISJOINT_BACKGROUND_DECLARED_ACCESS &&
       r->action != SG_EFFECT_REQUIRE_DISJOINT_BACKGROUND_CAPTURED_READS) ||
      (relative_reader && !relative_pair &&
       r->action != SG_EFFECT_REQUIRE_DISJOINT_BACKGROUND_DECLARED_ACCESS &&
       r->action != SG_EFFECT_REQUIRE_DISJOINT_BACKGROUND_CAPTURED_WRITES) ||
      (r->invalidator && relative_nonroute_helper_key(r->invalidator)))
    return false;
  if (r->first.kind == SG_EFFECT_COMMAND_EDITOR_OPTION_STATE ||
      r->second.kind == SG_EFFECT_COMMAND_EDITOR_OPTION_STATE) {
    if (r->first.kind != SG_EFFECT_COMMAND_EDITOR_OPTION_STATE ||
        (r->action != SG_EFFECT_REQUIRE && r->action != SG_EFFECT_DENY_IF) ||
        !unary_effect_rule(r) || r->invalidator)
      return false;
  }
  if (r->first.kind == SG_EFFECT_EDITOR_OPTION_WRITE ||
      r->second.kind == SG_EFFECT_EDITOR_OPTION_WRITE) {
    if (r->first.kind != SG_EFFECT_EDITOR_OPTION_WRITE ||
        r->action != SG_EFFECT_DENY_IF || !unary_effect_rule(r) ||
        r->invalidator)
      return false;
  }
  if ((lexical_tree_union_mode(scope_path_match(&r->second)) &&
       r->second.kind != SG_EFFECT_PERMISSION_TARGET_TAIL &&
       !background_file_scope_kind(&r->second)) ||
      (r->invalidator &&
       lexical_tree_union_mode(scope_path_match(r->invalidator))))
    return false;
  if (launch_tree_union_kind(r->first.kind) && r->first.launch_root_union &&
      !(unary_effect_rule(r) &&
        (r->action == SG_EFFECT_REQUIRE || r->action == SG_EFFECT_DENY_IF)))
    return false;

  if (r->command_keys_are_absolute_paths && !key_operand_relation(r->action))
    return false;
  if (r->command_keys_at_invocation_cwd &&
      (!r->command_keys_are_absolute_paths ||
       (r->first.kind == SG_EFFECT_COMMAND_HELPER_KEY &&
        (!r->first.operand_model ||
         !r->first.operand_model->helper_file_relative_to_invocation)) ||
       (r->second.kind == SG_EFFECT_COMMAND_HELPER_KEY &&
        (!r->second.operand_model ||
         !r->second.operand_model->helper_file_relative_to_invocation))))
    return false;
  if (r->metadata_reset_on_output &&
      (!file_observation_kind(r->second.kind) ||
       (r->first.kind != SG_EFFECT_COMMAND_FILE_OPERAND &&
        r->first.kind != SG_EFFECT_COMMAND_FILE_TAIL &&
        r->first.kind != SG_EFFECT_INPUT_OPEN &&
        !metadata_launch_binding_kind(r->first.kind))))
    return false;
  if ((direct_open_scope_kind(r->first.kind) && r->first.path_open_modes &&
       !passive_pipeline_open_rule(r) && !combined_open_budget(r) &&
       !prior_return_action(r->action) &&
       !((r->action == SG_EFFECT_DENY_IF ||
          r->action == SG_EFFECT_RESTRICT_ON_MATCH) &&
         unary_effect_rule(r))) ||
      (direct_open_scope_kind(r->second.kind) && r->second.path_open_modes) ||
      (r->invalidator && direct_open_scope_kind(r->invalidator->kind) &&
       r->invalidator->path_open_modes))
    return false;

  if ((r->first.kind == SG_EFFECT_COMMAND_FILE_TAIL && r->first.path &&
       !file_observation_kind(r->second.kind)) ||
      (r->second.kind == SG_EFFECT_COMMAND_FILE_TAIL && r->second.path) ||
      (r->invalidator && r->invalidator->kind == SG_EFFECT_COMMAND_FILE_TAIL &&
       r->invalidator->path))
    return false;
  sg_effect_operand_bytes_t classes = r->pipe_environment_classes;
  if (classes.length) {
    pipe_env_value_t members[PIPE_ENV_VALUE_LIMIT];
    if ((!pipe_env_precedence_rule(r) &&
         !pipe_env_equality_action(r->action)) ||
        !pipe_env_classes(classes, members, true))
      return false;
  } else if (classes.data) {
    return false;
  }
  sg_effect_operand_bytes_t pairs = r->pipe_environment_pairs;
  if (pairs.length) {
    pipe_env_pair_t members[PIPE_ENV_PAIR_LIMIT];
    if (classes.length ||
        (!pipe_env_precedence_rule(r) &&
         !pipe_env_equality_action(r->action)) ||
        !pipe_env_pairs(pairs, members, true))
      return false;
  } else if (pairs.data) {
    return false;
  }
  if ((r->pipeline_peer_raw_return || r->pipeline_peer_phases ||
       r->pipeline_trigger_phases || r->pipeline_pair_outcomes ||
       r->pipeline_peer_order || pipeline_open_stage_kind(r->second.kind)) &&
      !pipeline_member_pair_action(r->action))
    return false;
  if (pipeline_open_stage_kind(r->first.kind) &&
      !pipeline_member_pair_action(r->action) &&
      !pipeline_completion_action(r->action))
    return false;
  if (((r->pipeline_peer_phases | r->pipeline_trigger_phases) &
       ~SG_EFFECT_PIPE_PEER_ALL) ||
      (r->pipeline_pair_outcomes & ~SHELL_STATUS_EITHER) ||
      r->pipeline_peer_order > SG_EFFECT_PIPE_PEER_PREVIOUS ||
      (r->pipeline_peer_phases && r->pipeline_peer_raw_return) ||
      (r->pipeline_trigger_phases && r->pipeline_completion_phase))
    return false;
  if (r->pipeline_completion_phase &&
      ((!pipeline_completion_action(r->action) &&
        !pipeline_member_pair_action(r->action) &&
        r->second.kind != SG_EFFECT_COMMAND_PIPELINE_COMPLETION) ||
       (unsigned)r->pipeline_completion_phase >
           SG_EFFECT_PIPELINE_AFTER_RAW_RETURN))
    return false;
  if (r->cleanup_exits &&
      ((!creator_cleanup_action(r->action) && !open_budget_action(r->action) &&
        !route_exclusion_action(r->action)) ||
       (r->cleanup_exits & ~SG_EFFECT_CLEANUP_EXIT_ALL)))
    return false;
  if (attempt_budget_action(r->action)) {
    unsigned cap = total_budget_action(r->action) ? SG_EFFECT_MAX_TOTAL_ATTEMPTS
                                                  : SG_EFFECT_MAX_ATTEMPTS;
    if (!r->max_attempts || r->max_attempts > cap)
      return false;
  }
  if (explicit_distinct_key_cap(r->action) &&
      (!r->max_attempts || r->max_attempts > 3u))
    return false;
  if (r->background_conflict_proof_only && !background_output_action(r->action))
    return false;
  if (r->command_budget_phase != SG_EFFECT_COMMAND_BUDGET_INVOCATION) {
    sg_effect_kind_t path_kind =
        combined_open_budget(r) ? r->second.kind : r->first.kind;
    bool declared_paths =
        (path_kind == SG_EFFECT_COMMAND_FILE_OPERAND ||
         path_kind == SG_EFFECT_COMMAND_FILE_TAIL) &&
        (r->action == SG_EFFECT_REQUIRE_BOUNDED_ATTEMPTS ||
         r->action == SG_EFFECT_REQUIRE_TOTAL_PATH_ATTEMPTS ||
         r->action == SG_EFFECT_DENY_IF_TOTAL_PATH_ATTEMPTS_EXCEED ||
         proved_path_budget_action(r->action) ||
         distinct_target_cap(r->action));
    bool bounded_commands = r->action == SG_EFFECT_REQUIRE_BOUNDED_ATTEMPTS &&
                            (r->first.kind == SG_EFFECT_COMMAND ||
                             r->first.kind == SG_EFFECT_COMMAND_KEY ||
                             r->first.kind == SG_EFFECT_COMMAND_HELPER_KEY);
    if ((r->command_budget_phase != SG_EFFECT_COMMAND_BUDGET_RAW_SUCCESS &&
         r->command_budget_phase != SG_EFFECT_COMMAND_BUDGET_RAW_FAILURE) ||
        !(total_command_budget_action(r->action) ||
          proved_command_key_budget_action(r->action) || declared_paths ||
          bounded_commands))
      return false;
  }
  if (r->distinct_invocation_paths &&
      ((r->action != SG_EFFECT_REQUIRE_TOTAL_PATH_ATTEMPTS &&
        r->action != SG_EFFECT_DENY_IF_TOTAL_PATH_ATTEMPTS_EXCEED) ||
       !(r->first.kind == SG_EFFECT_COMMAND_FILE_TAIL ||
         (combined_open_budget(r) &&
          r->second.kind == SG_EFFECT_COMMAND_FILE_TAIL))))
    return false;
  if (r->action == SG_EFFECT_REQUIRE_TOTAL_PATH_ATTEMPTS &&
      !combined_open_budget(r) &&
      r->first.kind != SG_EFFECT_COMMAND_FILE_TAIL &&
      r->first.kind != SG_EFFECT_COMMAND_FILE_OPERAND &&
      r->first.kind != SG_EFFECT_AUX_FD_FILE_SLOT &&
      !route_binding_kind(r->first.kind))
    return false;
  if (r->invalidator_requires_success &&
      (!r->invalidator ||
       !(prior_return_action(r->action) ||
         r->action == SG_EFFECT_REQUIRE_FRESH_KEY) ||
       !command_byte_key_kind(r->first.kind) ||
       !command_byte_key_kind(r->second.kind) ||
       !command_byte_key_kind(r->invalidator->kind)))
    return false;
  if (r->invalidator) {
    const sg_effect_clause_t *c = r->invalidator;
    bool file =
        c->kind == SG_EFFECT_COMMAND_FILE_OPERAND &&
        (fresh_file_action(r->action) || batch_invocation_verification(r) ||
         (prior_return_action(r->action) &&
          (file_observation_kind(r->second.kind) ||
           (setup_path_selector_kind(r->first.kind) &&
            open_verifier_role(&r->second)) ||
           (lexical_route_role(&r->first) && lexical_route_role(&r->second)))));
    bool key = (prior_return_action(r->action) ||
                r->action == SG_EFFECT_REQUIRE_FRESH_KEY) &&
               command_byte_key_kind(r->first.kind) &&
               command_byte_key_kind(r->second.kind) &&
               command_byte_key_kind(c->kind);
    bool auxiliary_writer =
        auxiliary_route_binding_kind(c->kind) && c->auxiliary_open_modes &&
        !(c->auxiliary_open_modes & ~(OPEN_BUDGET_WRITE | OPEN_BUDGET_RDWR));
    bool output = prior_return_action(r->action) &&
                  (launch_output_binding_kind(c->kind) || auxiliary_writer) &&
                  (file_observation_kind(r->second.kind) ||
                   ((batch_invocation_verification(r) ||
                     setup_path_selector_kind(r->first.kind) ||
                     lexical_route_role(&r->first)) &&
                    (lexical_route_role(&r->second) ||
                     r->second.kind == SG_EFFECT_COMMAND_FILE_TAIL)));
    bool tail = c->kind == SG_EFFECT_COMMAND_FILE_TAIL &&
                ((prior_return_action(r->action) &&
                  (file_observation_kind(r->second.kind) ||
                   (setup_path_selector_kind(r->first.kind) &&
                    open_verifier_role(&r->second)))) ||
                 (r->action == SG_EFFECT_REQUIRE_FRESH_FILE_CAPTURED &&
                  setup_path_selector_kind(r->first.kind)) ||
                 batch_invocation_verification(r));
    if ((!file && !key && !output && !tail) ||
        (!output && (c->path || c->path_length)) || !valid_clause(c))
      return false;
  }
  switch (r->outcome) {
  case SG_VERDICT_REVIEW:
  case SG_VERDICT_NEEDS_REASON:
  case SG_VERDICT_DENY:
  case SG_VERDICT_DENY_ESCALATE:
    break;
  default:
    return false;
  }
  /* Relative opens use the reached setup census. A metadata prerequisite
   * also joins the selected occurrence's resolved lexical identity. */
  if (r->first.setup_path_at_open_cwd &&
      direct_open_scope_kind(r->first.kind) && r->action != SG_EFFECT_DENY_IF &&
      r->action != SG_EFFECT_RESTRICT_ON_MATCH &&
      !(prior_return_action(r->action) &&
        file_observation_kind(r->second.kind)))
    return false;
  if (!valid_clause(&r->first) || destination_kind(r->second.kind) ||
      (file_requirement_kind(r->second.kind) &&
       !origin_binding_scope_rule(r)) ||
      output_open_kind(r->second.kind) ||
      r->second.kind == SG_EFFECT_INPUT_OPEN ||
      pathname_budget_kind(r->second.kind) ||
      setup_limit_kind(r->second.kind) ||
      (launch_output_file_kind(r->second.kind) &&
       !origin_binding_scope_rule(r) &&
       !((r->action == SG_EFFECT_REQUIRE_NO_SHARED_KEY_ROUTE ||
          r->action == SG_EFFECT_DENY_IF_SHARED_KEY_ROUTE ||
          r->action == SG_EFFECT_REQUIRE_MATCHING_RELATIVE_FILE_OPERANDS ||
          r->action == SG_EFFECT_REQUIRE_FRESH_FILE_CAPTURED ||
          prior_return_action(r->action) || creator_cleanup_action(r->action) ||
          combined_open_budget(r)) &&
         launch_output_binding_kind(r->second.kind)) &&
       !(env_absence_kind(r->first.kind) &&
         (r->second.kind == SG_EFFECT_COMMAND_OUTPUT_FILE_IN_TREE ||
          r->second.kind == SG_EFFECT_COMMAND_OUTPUT_ROUTES))) ||
      r->second.kind == SG_EFFECT_COMMAND_STDIN_OUTPUT_FILES_DISTINCT ||
      r->second.kind == SG_EFFECT_COMMAND_STDOUT_STDERR_FILES_DISTINCT ||
      auxiliary_disjoint_kind(r->second.kind) ||
      (r->first.kind == SG_EFFECT_COMMAND_FILE_IS &&
       r->action != SG_EFFECT_REQUIRE))
    return false;
  if (r->first.kind == SG_EFFECT_EDITOR_OPTION_WRITE ||
      r->first.kind == SG_EFFECT_COMMAND_EDITOR_OPTION_STATE)
    return true;
  if (r->second.kind == SG_EFFECT_AUX_FD_FILE_SLOT)
    return false;
  if (r->first.kind == SG_EFFECT_AUX_FD_FILE_SLOT)
    return (r->action == SG_EFFECT_REQUIRE_TOTAL_PATH_ATTEMPTS ||
            r->action == SG_EFFECT_DENY_IF_TOTAL_PATH_ATTEMPTS_EXCEED) &&
           unary_effect_rule(r);
  if (passive_pipeline_open_rule(r))
    return (r->first.path ||
            r->first.kind == SG_EFFECT_PATHNAME_OPEN_BUDGET_IN_CWD_TREE) &&
           !r->first.owner_policy && unary_effect_rule(r);
  if (pipeline_member_pair_action(r->action))
    return !r->join && !r->invalidator &&
           (r->action != SG_EFFECT_REQUIRE_PIPE_MEMBER_PHASE_WITNESS ||
            r->pipeline_trigger_phases) &&
           (r->pipeline_completion_phase ==
                SG_EFFECT_PIPELINE_ANY_NORMAL_COMPLETION ||
            r->pipeline_completion_phase ==
                SG_EFFECT_PIPELINE_AFTER_RAW_FAILURE ||
            r->pipeline_completion_phase ==
                SG_EFFECT_PIPELINE_AFTER_SETUP_FAILURE) &&
           pipeline_member_selector(&r->first) &&
           pipeline_member_selector(&r->second) && valid_clause(&r->second);
  if (prior_pipeline_role_kind(r->second.kind))
    return prior_return_action(r->action) && !r->invalidator && !r->join &&
           (r->second.kind == SG_EFFECT_COMMAND_PIPELINE_COMPLETION ||
            r->action != SG_EFFECT_REQUIRE_PRIOR_RETURN) &&
           (r->first.kind == SG_EFFECT_COMMAND ||
            r->first.kind == SG_EFFECT_INPUT_OPEN ||
            output_open_kind(r->first.kind)) &&
           valid_clause(&r->second);
  if (r->first.kind == SG_EFFECT_COMMAND_PIPELINE_COMPLETION)
    return false;
  if (file_observation_kind(r->second.kind))
    return prior_return_action(r->action) &&
           (!r->second.setup_path_at_open_cwd ||
            (direct_open_scope_kind(r->first.kind) &&
             r->first.setup_path_at_open_cwd)) &&
           r->join == SG_EFFECT_JOIN_FILE &&
           (!direct_open_scope_kind(r->first.kind) || r->first.path) &&
           (r->first.kind == SG_EFFECT_COMMAND_FILE_OPERAND ||
            r->first.kind == SG_EFFECT_COMMAND_FILE_TAIL ||
            r->first.kind == SG_EFFECT_INPUT_OPEN ||
            metadata_launch_binding_kind(r->first.kind) ||
            output_open_kind(r->first.kind)) &&
           valid_clause(&r->second);
  if (file_observation_kind(r->first.kind))
    return false;
  if (proved_path_budget_action(r->action)) {
    if (r->invalidator)
      return false;
    if (combined_open_budget(r))
      return unary_effect_rule(r) ||
             ((r->second.kind == SG_EFFECT_COMMAND_FILE_OPERAND ||
               r->second.kind == SG_EFFECT_COMMAND_FILE_TAIL) &&
              !r->second.path && r->join == SG_EFFECT_JOIN_FILE &&
              valid_clause(&r->second));
    return (r->first.kind == SG_EFFECT_COMMAND_FILE_OPERAND ||
            r->first.kind == SG_EFFECT_COMMAND_FILE_TAIL ||
            (r->action == SG_EFFECT_DENY_IF_TOTAL_PATH_ATTEMPTS_EXCEED &&
             route_binding_kind(r->first.kind))) &&
           unary_effect_rule(r);
  }
  if (proved_command_key_budget_action(r->action))
    return command_byte_key_kind(r->first.kind) && unary_effect_rule(r) &&
           !r->invalidator;
  if (total_command_budget_action(r->action))
    return unary_effect_rule(r) && !r->invalidator &&
           (r->first.kind == SG_EFFECT_COMMAND_ARGV_TAIL ||
            (r->first.kind == SG_EFFECT_COMMAND && r->first.owner_policy &&
             !r->first.path && !r->first.path_length));
  bool declared_writer =
      (r->first.kind == SG_EFFECT_COMMAND_HELPER_KEY && !r->first.path &&
       !r->first.path_length) ||
      r->first.kind == SG_EFFECT_COMMAND_FILE_OPERAND ||
      r->first.kind == SG_EFFECT_COMMAND_FILE_TAIL ||
      r->first.kind == SG_EFFECT_BACKGROUND_DECLARED_FILE_TAIL_IN_SCOPE ||
      launch_output_binding_kind(r->first.kind) ||
      auxiliary_access_role(&r->first, false);
  bool declared_reader =
      (r->second.kind == SG_EFFECT_COMMAND_HELPER_KEY && !r->second.path &&
       !r->second.path_length) ||
      r->second.kind == SG_EFFECT_COMMAND_FILE_OPERAND ||
      r->second.kind == SG_EFFECT_COMMAND_FILE_TAIL ||
      r->second.kind == SG_EFFECT_BACKGROUND_DECLARED_FILE_TAIL_IN_SCOPE ||
      launch_input_binding_kind(r->second.kind) ||
      auxiliary_access_role(&r->second, true);
  if (r->action == SG_EFFECT_REQUIRE_DISJOINT_BACKGROUND_DECLARED_ACCESS)
    return declared_writer && declared_reader &&
           r->join == SG_EFFECT_JOIN_FILE && valid_clause(&r->second);
  if (r->action == SG_EFFECT_REQUIRE_DISJOINT_BACKGROUND_CAPTURED_READS)
    return declared_writer &&
           (r->second.kind == SG_EFFECT_COMMAND ||
            r->second.kind == SG_EFFECT_BACKGROUND_OPEN_IN_SCOPE) &&
           r->second.owner_policy && r->join == SG_EFFECT_JOIN_FILE &&
           valid_clause(&r->second);
  if (r->action == SG_EFFECT_REQUIRE_DISJOINT_BACKGROUND_CAPTURED_WRITES)
    return (r->first.kind == SG_EFFECT_COMMAND ||
            r->first.kind == SG_EFFECT_BACKGROUND_OPEN_IN_SCOPE) &&
           r->first.owner_policy && declared_reader &&
           r->join == SG_EFFECT_JOIN_FILE && valid_clause(&r->second);
  if (r->action == SG_EFFECT_REQUIRE_DISJOINT_BACKGROUND_CAPTURED_ACCESS)
    return (r->first.kind == SG_EFFECT_COMMAND ||
            r->first.kind == SG_EFFECT_BACKGROUND_OPEN_IN_SCOPE) &&
           r->first.owner_policy &&
           (r->second.kind == SG_EFFECT_COMMAND ||
            r->second.kind == SG_EFFECT_BACKGROUND_OPEN_IN_SCOPE) &&
           r->second.owner_policy && r->join == SG_EFFECT_JOIN_FILE &&
           valid_clause(&r->second);
  if (r->first.kind == SG_EFFECT_BACKGROUND_DECLARED_FILE_TAIL_IN_SCOPE ||
      r->second.kind == SG_EFFECT_BACKGROUND_DECLARED_FILE_TAIL_IN_SCOPE)
    return false;
  if (r->second.kind == SG_EFFECT_BACKGROUND_OPEN_IN_SCOPE)
    return false;
  if (r->first.kind == SG_EFFECT_BACKGROUND_OPEN_IN_SCOPE)
    return background_open_captures(r->action) && unary_effect_rule(r);
  if (r->action == SG_EFFECT_REQUIRE_DISJOINT_BACKGROUND_PATH_ACCESS)
    return r->first.kind == SG_EFFECT_COMMAND && r->first.owner_policy &&
           unary_effect_rule(r);
  if (creator_cleanup_action(r->action) &&
      r->first.kind == SG_EFFECT_COMMAND_FILE_TAIL)
    return r->join == SG_EFFECT_JOIN_FILE &&
           (lexical_route_role(&r->second) ||
            r->second.kind == SG_EFFECT_COMMAND_FILE_TAIL) &&
           valid_clause(&r->second);
  if (creator_cleanup_action(r->action) &&
      r->second.kind == SG_EFFECT_COMMAND_FILE_TAIL &&
      lexical_route_role(&r->first))
    return r->join == SG_EFFECT_JOIN_FILE && valid_clause(&r->second);
  if (batch_invocation_verification(r))
    return r->join == SG_EFFECT_JOIN_FILE &&
           ((r->second.kind == SG_EFFECT_COMMAND_FILE_OPERAND &&
             !r->second.path) ||
            r->second.kind == SG_EFFECT_COMMAND_FILE_TAIL ||
            launch_output_binding_kind(r->second.kind) ||
            auxiliary_route_binding_kind(r->second.kind) ||
            (prior_return_action(r->action) &&
             launch_input_binding_kind(r->second.kind))) &&
           valid_clause(&r->second);
  if ((r->action == SG_EFFECT_REQUIRE_NO_SHARED_KEY_ROUTE ||
       r->action == SG_EFFECT_DENY_IF_SHARED_KEY_ROUTE) &&
      (r->first.kind == SG_EFFECT_COMMAND_FILE_TAIL ||
       r->second.kind == SG_EFFECT_COMMAND_FILE_TAIL))
    return r->join == SG_EFFECT_JOIN_FILE &&
           (lexical_route_role(&r->first) ||
            r->first.kind == SG_EFFECT_COMMAND_FILE_TAIL) &&
           (lexical_route_role(&r->second) ||
            r->second.kind == SG_EFFECT_COMMAND_FILE_TAIL) &&
           valid_clause(&r->second);
  if (r->second.kind == SG_EFFECT_COMMAND_FILE_TAIL &&
      !combined_open_budget(r) &&
      r->first.kind != SG_EFFECT_OUTPUT_OPEN_TRUNCATE &&
      !(r->action == SG_EFFECT_REQUIRE_PRIOR_SUCCESS &&
        (r->first.kind == SG_EFFECT_INPUT_OPEN ||
         output_open_kind(r->first.kind))) &&
      !(r->action == SG_EFFECT_REQUIRE_FRESH_FILE_CAPTURED &&
        r->first.kind == SG_EFFECT_INPUT_OPEN) &&
      !(r->action == SG_EFFECT_REQUIRE_CLEANUP_ATTEMPT &&
        (r->first.kind == SG_EFFECT_INPUT_OPEN ||
         output_open_kind(r->first.kind))))
    return false;
  if (r->first.kind == SG_EFFECT_COMMAND_FILE_TAIL) {
    if (background_output_action(r->action) || open_budget_action(r->action))
      return unary_effect_rule(r);
    if (!operand_root_relation(r->action) ||
        r->join != SG_EFFECT_JOIN_OPERANDS ||
        r->second.kind != SG_EFFECT_COMMAND_FILE_OPERAND || r->second.path ||
        r->second.path_length ||
        r->first.owner_policy != r->second.owner_policy ||
        !valid_clause(&r->second))
      return false;
    const sg_effect_operand_model_t *target = r->first.operand_model;
    const sg_effect_operand_model_t *root = r->second.operand_model;
    return (!target->path_window_marker.length ||
            valid_tail_marker_option(target, target->path_window_marker)) &&
           plain_file_model(root) && root->argument + 1u == target->argument &&
           root->shape_policy == target->shape_policy &&
           equal_operand_bytes(root->command, target->command);
  }

  if (r->first.kind == SG_EFFECT_OUTPUT_OPEN_TRUNCATE) {
    if (prior_return_action(r->action))
      return r->second.kind == SG_EFFECT_COMMAND && r->second.owner_policy &&
             !r->join && !r->invalidator && valid_clause(&r->second);
    return (r->action == SG_EFFECT_DENY_IF ||
            r->action == SG_EFFECT_RESTRICT_ON_MATCH) &&
           (unary_effect_rule(r) ||
            ((r->second.kind == SG_EFFECT_COMMAND_FILE_OPERAND ||
              r->second.kind == SG_EFFECT_COMMAND_FILE_TAIL ||
              launch_input_binding_kind(r->second.kind) ||
              auxiliary_route_binding_kind(r->second.kind)) &&
             r->join == (SG_EFFECT_JOIN_OWNER | SG_EFFECT_JOIN_FILE) &&
             valid_clause(&r->second)));
  }
  if (setup_path_selector_kind(r->first.kind) &&
      r->action == SG_EFFECT_REQUIRE_CLEANUP_ATTEMPT) {
    if (route_binding_kind(r->second.kind) ||
        r->second.kind == SG_EFFECT_COMMAND_FILE_TAIL)
      return r->join == SG_EFFECT_JOIN_FILE && valid_clause(&r->second);
    return r->second.kind == SG_EFFECT_COMMAND_FILE_OPERAND &&
           r->join == SG_EFFECT_JOIN_FILE && valid_clause(&r->second) &&
           (!r->second.path || (exact_open_scope(&r->first) &&
                                same_required_path(&r->first, &r->second)));
  }
  if (r->action == SG_EFFECT_REQUIRE_FRESH_FILE_CAPTURED &&
      setup_path_selector_kind(r->first.kind) &&
      !output_open_kind(r->first.kind))
    return (r->first.kind == SG_EFFECT_INPUT_OPEN ||
            r->first.path_open_modes == OPEN_BUDGET_READ) &&
           r->join == SG_EFFECT_JOIN_FILE &&
           ((r->second.kind == SG_EFFECT_COMMAND_FILE_OPERAND &&
             !r->second.path) ||
            r->second.kind == SG_EFFECT_COMMAND_FILE_TAIL ||
            launch_output_binding_kind(r->second.kind)) &&
           valid_clause(&r->second);
  if (pathname_budget_kind(r->first.kind)) {
    if (prior_return_action(r->action))
      return r->join == SG_EFFECT_JOIN_FILE && open_verifier_role(&r->second) &&
             valid_clause(&r->second);
    if (!open_budget_action(r->action))
      return false;
    if (route_binding_kind(r->second.kind))
      return r->join == SG_EFFECT_JOIN_FILE && valid_clause(&r->second);
    if (r->second.kind == SG_EFFECT_COMMAND_FILE_OPERAND ||
        r->second.kind == SG_EFFECT_COMMAND_FILE_TAIL)
      return !r->second.path && r->join == SG_EFFECT_JOIN_FILE &&
             valid_clause(&r->second);
    return unary_effect_rule(r);
  }
  if (r->first.kind == SG_EFFECT_INPUT_OPEN ||
      output_open_kind(r->first.kind)) {
    if (lexical_tree_union_mode(scope_path_match(&r->first)))
      return (r->action == SG_EFFECT_DENY_IF ||
              r->action == SG_EFFECT_RESTRICT_ON_MATCH) &&
             unary_effect_rule(r);
    if (combined_open_budget(r) && route_binding_kind(r->second.kind))
      return r->join == SG_EFFECT_JOIN_FILE && valid_clause(&r->second);
    if (open_budget_action(r->action) &&
        (r->second.kind == SG_EFFECT_COMMAND_FILE_OPERAND ||
         r->second.kind == SG_EFFECT_COMMAND_FILE_TAIL))
      return !r->second.path && r->join == SG_EFFECT_JOIN_FILE &&
             valid_clause(&r->second);
    if (open_budget_action(r->action))
      return unary_effect_rule(r);
    if (prior_return_action(r->action)) {
      if (open_verifier_role(&r->second))
        return r->join == SG_EFFECT_JOIN_FILE && valid_clause(&r->second);
      return r->second.kind == SG_EFFECT_COMMAND && r->second.owner_policy &&
             !r->join && valid_clause(&r->second);
    }
    return (r->action == SG_EFFECT_DENY_IF ||
            r->action == SG_EFFECT_RESTRICT_ON_MATCH) &&
           unary_effect_rule(r);
  }
  if (file_tree_requirement_kind(r->first.kind) ||
      operand_file_binding_kind(r->first.kind) ||
      path_tail_fixed_root_union(r->first.kind) ||
      r->first.kind == SG_EFFECT_COMMAND_PATH_TAIL_IN_CWD_TREE)
    return (r->action == SG_EFFECT_REQUIRE || r->action == SG_EFFECT_DENY_IF) &&
           unary_effect_rule(r);
  if (r->action == SG_EFFECT_REQUIRE_FRESH_FILE_CAPTURED &&
      (launch_output_binding_kind(r->second.kind) ||
       auxiliary_route_binding_kind(r->first.kind) ||
       auxiliary_route_binding_kind(r->second.kind)))
    return (launch_input_binding_kind(r->first.kind) ||
            auxiliary_route_binding_kind(r->first.kind) ||
            (r->first.kind == SG_EFFECT_COMMAND_FILE_OPERAND &&
             !r->first.path)) &&
           (launch_output_binding_kind(r->second.kind) ||
            auxiliary_route_binding_kind(r->second.kind) ||
            (r->second.kind == SG_EFFECT_COMMAND_FILE_OPERAND &&
             !r->second.path)) &&
           r->join == SG_EFFECT_JOIN_FILE && valid_clause(&r->second);
  if (command_route_exclusion(r->action))
    return r->first.kind == SG_EFFECT_COMMAND && r->first.owner_policy &&
           r->second.kind == SG_EFFECT_COMMAND && r->second.owner_policy &&
           !r->join && valid_clause(&r->second);
  if (r->action == SG_EFFECT_DENY_IF_SHARED_KEY_ROUTE ||
      r->action == SG_EFFECT_REQUIRE_NO_SHARED_KEY_ROUTE) {
    if (command_byte_key_kind(r->first.kind))
      return command_byte_key_kind(r->second.kind) && !r->join &&
             valid_clause(&r->second);
    return lexical_route_role(&r->first) && lexical_route_role(&r->second) &&
           r->join == SG_EFFECT_JOIN_FILE && valid_clause(&r->second);
  }
  if (prior_return_action(r->action) && command_byte_key_kind(r->first.kind))
    return command_byte_key_kind(r->second.kind) && !r->join &&
           valid_clause(&r->second);
  if (r->action == SG_EFFECT_REQUIRE_FRESH_KEY)
    return command_byte_key_kind(r->first.kind) &&
           command_byte_key_kind(r->second.kind) && !r->join &&
           valid_clause(&r->second);
  if (creator_cleanup_action(r->action) && command_byte_key_kind(r->first.kind))
    return command_byte_key_kind(r->second.kind) && !r->join &&
           valid_clause(&r->second);
  if (r->second.kind == SG_EFFECT_COMMAND_HELPER_KEY)
    return key_operand_relation(r->action) &&
           r->join == SG_EFFECT_JOIN_OPERANDS &&
           command_byte_key_kind(r->first.kind) &&
           r->first.owner_policy == r->second.owner_policy &&
           valid_clause(&r->second) &&
           equal_operand_bytes(r->first.operand_model->command,
                               r->second.operand_model->command);
  if (r->first.kind == SG_EFFECT_COMMAND_HELPER_KEY)
    return (r->action == SG_EFFECT_REQUIRE_BOUNDED_ATTEMPTS ||
            distinct_target_cap(r->action)) &&
           unary_effect_rule(r) && !r->invalidator;
  if (operand_pair_requirement(r->action)) {
    sg_effect_kind_t kind = key_operand_relation(r->action)
                                ? SG_EFFECT_COMMAND_KEY
                                : SG_EFFECT_COMMAND_FILE_OPERAND;
    bool relative =
        r->action == SG_EFFECT_REQUIRE_MATCHING_RELATIVE_FILE_OPERANDS;
    bool paths = relative
                     ? r->first.path && r->second.path &&
                           valid_path_components(r->first.path,
                                                 r->first.path_length, true) &&
                           valid_path_components(r->second.path,
                                                 r->second.path_length, true)
                     : !r->first.path && !r->second.path;
    if (relative && route_binding_kind(r->second.kind))
      return r->join == (SG_EFFECT_JOIN_OWNER | SG_EFFECT_JOIN_FILE) &&
             r->first.kind == SG_EFFECT_COMMAND_FILE_OPERAND && paths &&
             (r->second.kind == SG_EFFECT_COMMAND_STDIN_FILE_IN_TREE ||
              r->second.kind == SG_EFFECT_COMMAND_OUTPUT_FILE_IN_TREE) &&
             r->first.owner_policy == r->second.owner_policy &&
             valid_clause(&r->second);
    return r->join == SG_EFFECT_JOIN_OPERANDS && r->first.kind == kind &&
           r->second.kind == kind && paths &&
           r->first.owner_policy == r->second.owner_policy &&
           valid_clause(&r->second) &&
           equal_operand_bytes(r->first.operand_model->command,
                               r->second.operand_model->command);
  }
  if (setting_env_default_kind(r->first.kind) ||
      setting_env_keeps_empty(r->first.kind) ||
      ((setting_env_default_kind(r->second.kind) ||
        setting_env_keeps_empty(r->second.kind)) &&
       !layered_setting_rule(r)))
    return false;
  if (layered_setting_rule(r))
    return (declared_setting_kind(r->first.kind) ||
            helper_last_setting_kind(r->first.kind)) &&
           r->first.kind != SG_EFFECT_COMMAND_MARKER_ABSENT &&
           (r->first.kind == SG_EFFECT_COMMAND_LAST_OPTION_DECIMAL_RANGE ||
            r->first.kind ==
                SG_EFFECT_COMMAND_HELPER_LAST_OPTION_DECIMAL_RANGE ||
            r->first.setting_value_length ||
            r->first.operand_model->setting_empty_is_value) &&
           setting_env_fallback_kind(r->second.kind) &&
           r->second.owner_policy == r->first.owner_policy && !r->join &&
           valid_clause(&r->second);
  if (prior_return_action(r->action) &&
      (route_binding_kind(r->first.kind) || route_binding_kind(r->second.kind)))
    return lexical_route_role(&r->first) && lexical_route_role(&r->second) &&
           r->join == SG_EFFECT_JOIN_FILE && valid_clause(&r->second);
  if (creator_cleanup_action(r->action) && route_binding_kind(r->second.kind))
    return lexical_route_role(&r->first) && r->join == SG_EFFECT_JOIN_FILE &&
           valid_clause(&r->second);
  if (origin_data_position_rule(r)) {
    const sg_effect_operand_model_t *origin = r->first.operand_model;
    const sg_effect_operand_model_t *window = r->second.operand_model;
    if (r->join != SG_EFFECT_JOIN_OWNER ||
        r->first.owner_policy != r->second.owner_policy ||
        !valid_clause(&r->second) ||
        origin->shape_policy != window->shape_policy ||
        !equal_operand_bytes(origin->command, window->command))
      return false;
    if (r->second.kind == SG_EFFECT_COMMAND_HELPER_ARG_IN_MARKED_TAIL)
      return r->first.peer_policy == r->second.peer_policy &&
             r->first.helper_value_argument ==
                 r->second.helper_marked_field_argument &&
             !origin->helper_data_marker.length &&
             same_outer_helper_window(origin, window);
    return origin->from_end == r->second.marked_field_from_end &&
           !origin->data_window_marker.length &&
           origin->argument == r->second.marked_field_argument;
  }
  if (r->second.kind == SG_EFFECT_COMMAND_KEY ||
      (stdin_requirement_kind(r->second.kind) &&
       !origin_binding_scope_rule(r) &&
       !(r->second.kind == SG_EFFECT_COMMAND_STDIN_PIPE_FROM &&
         (environment_pipe_subject_kind(r->first.kind) ||
          scoped_origin_rule(r)))) ||
      r->second.kind == SG_EFFECT_COMMAND_OUTPUTS_SEPARATE ||
      soft_limit_kind(r->second.kind) || executable_path_kind(r->second.kind) ||
      umask_kind(r->second.kind) ||
      (argv_property_kind(r->second.kind) &&
       !helper_environment_scope_rule(r) &&
       !helper_launch_limit_scope_rule(r) &&
       !helper_launch_umask_scope_rule(r)))
    return false;
  if (umask_kind(r->first.kind) || setup_limit_kind(r->first.kind))
    return ((r->action == SG_EFFECT_REQUIRE ||
             r->action == SG_EFFECT_DENY_IF) &&
            unary_effect_rule(r)) ||
           (helper_launch_umask_scope_rule(r) && valid_helper_launch_scope(r));
  if (auxiliary_pipe_scope_kind(r->first.kind) ||
      (auxiliary_pipe_scope_kind(r->second.kind) && !scoped_origin_rule(r)))
    return false;
  if (scoped_origin_rule(r))
    return (receiving_pipe_scope_kind(r->second.kind)
                ? r->second.owner_policy == r->first.owner_policy
                : !r->second.owner_policy) &&
           (nonpipe_output_kind(r->second.kind) || r->second.peer_policy) &&
           valid_clause(&r->second);
  if (r->first.kind == SG_EFFECT_PERMISSION_TARGET_TAIL ||
      (r->second.kind == SG_EFFECT_PERMISSION_TARGET_TAIL &&
       r->first.kind != SG_EFFECT_COMMAND_OCTAL_MODE_MASK))
    return false;
  if (r->first.kind == SG_EFFECT_COMMAND_OCTAL_MODE_MASK) {
    if (r->action != SG_EFFECT_REQUIRE && r->action != SG_EFFECT_DENY_IF)
      return false;
    if (unary_effect_rule(r))
      return true;
    if (r->join != SG_EFFECT_JOIN_OWNER ||
        r->second.owner_policy != r->first.owner_policy ||
        !valid_clause(&r->second))
      return false;
    if (r->second.kind == SG_EFFECT_PERMISSION_TARGET_TAIL) {
      const sg_effect_operand_model_t *mode = r->first.operand_model;
      const sg_effect_operand_model_t *tail = r->second.operand_model;
      return !mode->from_end &&
             (mode->data_window_marker.length ||
              mode->argument < tail->argument) &&
             equal_operand_bytes(mode->command, tail->command);
    }
    return r->second.kind == SG_EFFECT_PERMISSION_TARGET;
  }
  if (origin_binding_scope_rule(r))
    return (r->action == SG_EFFECT_REQUIRE || r->action == SG_EFFECT_DENY_IF) &&
           r->join == SG_EFFECT_JOIN_OWNER &&
           r->first.owner_policy == r->second.owner_policy &&
           valid_clause(&r->second);
  if (destination_kind(r->first.kind) || helper_proof_only_kind(r->first.kind))
    return (r->action == SG_EFFECT_REQUIRE || r->action == SG_EFFECT_DENY_IF) &&
           unary_effect_rule(r);
  if (protected_parameter_kind(r->first.kind) ||
      literal_source_kind(r->first.kind) ||
      declared_setting_kind(r->first.kind) ||
      numeric_argv_bounds(r->first.kind) || marked_data_kind(r->first.kind) ||
      r->first.kind == SG_EFFECT_COMMAND_ARG_TAIL_NO_PREFIX)
    return (r->action == SG_EFFECT_REQUIRE || r->action == SG_EFFECT_DENY_IF) &&
           unary_effect_rule(r);
  if (soft_limit_kind(r->first.kind))
    return ((r->action == SG_EFFECT_REQUIRE ||
             r->action == SG_EFFECT_DENY_IF) &&
            unary_effect_rule(r)) ||
           (helper_launch_limit_scope_rule(r) && valid_helper_launch_scope(r));
  if (r->first.kind == SG_EFFECT_COMMAND_EXPLICIT_EXECUTABLE_PATH_IS ||
      r->first.kind == SG_EFFECT_COMMAND_EXPLICIT_EXECUTABLE_PATH_IN_TREES)
    return (r->action == SG_EFFECT_REQUIRE || r->action == SG_EFFECT_DENY_IF) &&
           unary_effect_rule(r);
  if ((creator_cleanup_action(r->action) &&
       route_binding_kind(r->first.kind)) ||
      (r->action == SG_EFFECT_REQUIRE_FRESH_FILE_CAPTURED &&
       launch_input_binding_kind(r->first.kind)))
    return r->second.kind == SG_EFFECT_COMMAND_FILE_OPERAND &&
           !r->second.path && r->join == SG_EFFECT_JOIN_FILE &&
           valid_clause(&r->second);
  if (r->first.kind == SG_EFFECT_COMMAND_FILE_OPERAND &&
      r->action == SG_EFFECT_REQUIRE_TOTAL_PATH_ATTEMPTS)
    return unary_effect_rule(r);
  if (route_binding_kind(r->first.kind) &&
      (open_budget_action(r->action) ||
       r->action == SG_EFFECT_REQUIRE_NO_FILE_RETRY ||
       r->action == SG_EFFECT_REQUIRE_AT_MOST_TWO_ATTEMPTS))
    return unary_effect_rule(r);
  if (launch_disjoint_kind(r->first.kind) ||
      launch_cwd_file_kind(r->first.kind) ||
      route_binding_kind(r->first.kind) ||
      launch_file_requirement_kind(r->first.kind))
    return (r->action == SG_EFFECT_REQUIRE || r->action == SG_EFFECT_DENY_IF) &&
           unary_effect_rule(r);
  if (launch_route_class_kind(r->first.kind) ||
      launch_output_mode_tree_kind(r->first.kind))
    return (r->action == SG_EFFECT_REQUIRE || r->action == SG_EFFECT_DENY_IF) &&
           unary_effect_rule(r);
  if (helper_root_target_kind(r->first.kind))
    return (r->action == SG_EFFECT_REQUIRE || r->action == SG_EFFECT_DENY_IF) &&
           unary_effect_rule(r);
  if (helper_last_setting_kind(r->first.kind))
    return (r->action == SG_EFFECT_REQUIRE || r->action == SG_EFFECT_DENY_IF) &&
           unary_effect_rule(r);
  if (r->first.kind == SG_EFFECT_COMMAND_ARGV_TAIL &&
      (pipeline_completion_action(r->action) ||
       r->action == SG_EFFECT_REQUIRE_PIPE_FAILURE_STATUS ||
       r->action == SG_EFFECT_REQUIRE_PIPE_SETUP_FAILURE_STATUS ||
       r->action == SG_EFFECT_DENY_IF_PIPE_FAILURE_MASKED ||
       r->action == SG_EFFECT_DENY_IF_PIPE_SETUP_FAILURE_MASKED))
    return unary_effect_rule(r);
  if (stdin_requirement_kind(r->first.kind) ||
      launch_output_file_kind(r->first.kind) ||
      executable_path_kind(r->first.kind) || argv_property_kind(r->first.kind))
    return r->action == SG_EFFECT_REQUIRE && unary_effect_rule(r);
  if (pipeline_open_stage_kind(r->first.kind))
    return pipeline_completion_action(r->action) && unary_effect_rule(r) &&
           (r->first.kind == SG_EFFECT_PIPE_STAGE_OPEN ||
            !r->pipeline_completion_phase ||
            r->pipeline_completion_phase ==
                SG_EFFECT_PIPELINE_AFTER_SETUP_SUCCESS ||
            r->pipeline_completion_phase ==
                SG_EFFECT_PIPELINE_AFTER_SETUP_FAILURE);
  if (passive_pipeline_body_kind(r->first.kind)) {
    if (pipeline_completion_action(r->action))
      return r->pipeline_completion_phase <=
                 SG_EFFECT_PIPELINE_AFTER_RAW_FAILURE &&
             unary_effect_rule(r);
    return (r->action == SG_EFFECT_REQUIRE_PIPE_FAILURE_STATUS ||
            r->action == SG_EFFECT_DENY_IF_PIPE_FAILURE_MASKED) &&
           unary_effect_rule(r);
  }
  if (pipeline_completion_action(r->action) ||
      r->action == SG_EFFECT_REQUIRE_PIPE_FAILURE_STATUS ||
      r->action == SG_EFFECT_REQUIRE_PIPE_SETUP_FAILURE_STATUS ||
      r->action == SG_EFFECT_DENY_IF_PIPE_FAILURE_MASKED ||
      r->action == SG_EFFECT_DENY_IF_PIPE_SETUP_FAILURE_MASKED)
    return r->first.kind == SG_EFFECT_COMMAND && r->first.owner_policy &&
           unary_effect_rule(r);

  if (r->action == SG_EFFECT_REQUIRE_PIPE_STDOUT_ONLY)
    return r->first.kind == SG_EFFECT_PIPE_STDOUT_TO_STDIN &&
           r->first.owner_policy && r->first.peer_policy &&
           unary_effect_rule(r);
  if ((pipe_env_precedence_rule(r) || pipe_env_literal_action(r->action) ||
       pipe_env_equality_action(r->action)) &&
      (r->first.pipe_producer_descriptor > 2 ||
       r->second.pipe_producer_descriptor))
    return false;
  if (pipe_env_precedence_rule(r)) {
    if (r->first.kind != SG_EFFECT_COMMAND_ENV_PRECEDENCE || r->join ||
        !r->second.owner_policy || r->second.required_umask ||
        !valid_clause(&r->second))
      return false;
    if (r->second.kind == SG_EFFECT_COMMAND)
      return true;
    if (r->second.kind != SG_EFFECT_COMMAND_ENV_PRECEDENCE)
      return false;
    sg_effect_operand_bytes_t left[ENV_PREFIX_WIDTH], right[ENV_PREFIX_WIDTH];
    size_t n = split_env_profile(r->first.environment_precedence,
                                 r->first.environment_precedence_length, left);
    size_t m =
        split_env_profile(r->second.environment_precedence,
                          r->second.environment_precedence_length, right);
    return distinct_pipe_profile_names(left, n, right, m) <= ENV_PREFIX_WIDTH;
  }
  if (r->first.kind == SG_EFFECT_COMMAND_ENV_PRECEDENCE ||
      r->second.kind == SG_EFFECT_COMMAND_ENV_PRECEDENCE)
    return false;
  if (pipe_env_equality_action(r->action))
    return r->first.kind == SG_EFFECT_COMMAND_ENV_PREFIX &&
           r->second.kind == SG_EFFECT_COMMAND_ENV_PREFIX && !r->join &&
           valid_clause(&r->second);
  if (pipe_env_literal_action(r->action))
    return r->first.kind == SG_EFFECT_COMMAND_ENV_LITERAL &&
           r->second.kind == SG_EFFECT_COMMAND_ENV_LITERAL && !r->join &&
           valid_clause(&r->second);
  if (unary_env_kind(r->second.kind))
    return false;
  if (helper_environment_scope_rule(r))
    return valid_helper_launch_scope(r);

  if (environment_pipe_subject_kind(r->first.kind) &&
      environment_pipe_kind(r->second.kind))
    return (r->action == SG_EFFECT_REQUIRE || r->action == SG_EFFECT_DENY_IF) &&
           r->join == SG_EFFECT_JOIN_OWNER &&
           (r->second.kind == SG_EFFECT_COMMAND_STDIN_PIPE_FROM
                ? r->second.owner_policy == r->first.owner_policy
                : !r->second.owner_policy) &&
           valid_clause(&r->second);
  if (env_absence_kind(r->first.kind) && r->second.kind != SG_EFFECT_NONE)
    return (r->action == SG_EFFECT_REQUIRE || r->action == SG_EFFECT_DENY_IF) &&
           r->join == SG_EFFECT_JOIN_OWNER &&
           (r->second.kind == SG_EFFECT_COMMAND_OUTPUT_FILE_IN_TREE ||
            r->second.kind == SG_EFFECT_COMMAND_OUTPUT_ROUTES) &&
           (r->first.kind != SG_EFFECT_EXPORT_REPORT_ENV_ABSENT ||
            r->second.output_descriptor == 1) &&
           r->second.owner_policy == r->first.owner_policy &&
           valid_clause(&r->second);
  if (unary_env_kind(r->first.kind))
    return (r->action == SG_EFFECT_REQUIRE || r->action == SG_EFFECT_DENY_IF) &&
           unary_effect_rule(r);
  bool first_operand = r->first.kind == SG_EFFECT_COMMAND_FILE_OPERAND;
  bool second_operand = r->second.kind == SG_EFFECT_COMMAND_FILE_OPERAND;
  if (background_output_action(r->action))
    return (first_operand ||
            (r->action ==
                 SG_EFFECT_REQUIRE_DISJOINT_BACKGROUND_OUTPUTS_CAPTURED &&
             r->first.kind == SG_EFFECT_COMMAND && r->first.owner_policy)) &&
           !r->first.path && unary_effect_rule(r);
  if (distinct_target_cap(r->action))
    return (first_operand || r->first.kind == SG_EFFECT_COMMAND_KEY) &&
           !r->first.path && unary_effect_rule(r);
  if (r->action == SG_EFFECT_REQUIRE_AT_MOST_TWO_ATTEMPTS ||
      r->action == SG_EFFECT_REQUIRE_BOUNDED_ATTEMPTS)
    return (first_operand ||
            (r->first.kind == SG_EFFECT_COMMAND && r->first.owner_policy) ||
            r->first.kind == SG_EFFECT_COMMAND_KEY) &&
           unary_effect_rule(r);
  if (r->action == SG_EFFECT_REQUIRE_NO_FILE_RETRY)
    return first_operand && unary_effect_rule(r);
  if (r->action == SG_EFFECT_REQUIRE_NO_COMMAND_RETRY)
    return (r->first.kind == SG_EFFECT_COMMAND ||
            r->first.kind == SG_EFFECT_COMMAND_KEY) &&
           r->first.owner_policy && unary_effect_rule(r);
  if (r->first.kind == SG_EFFECT_COMMAND_KEY)
    return false;
  if (creator_cleanup_action(r->action) || fresh_file_action(r->action))
    return first_operand && second_operand && r->join == SG_EFFECT_JOIN_FILE &&
           valid_clause(&r->second) &&
           (same_required_path(&r->first, &r->second) ||
            (!r->first.path && !r->second.path));
  if (r->join & SG_EFFECT_JOIN_OPERANDS)
    return r->action == SG_EFFECT_DENY_IF && first_operand && second_operand &&
           valid_clause(&r->second) &&
           !(r->join & ~(SG_EFFECT_JOIN_OPERANDS | SG_EFFECT_JOIN_FILE));
  switch (r->action) {
  case SG_EFFECT_RESTRICT_ON_MATCH:
  case SG_EFFECT_DENY_IF:
    break;
  case SG_EFFECT_REQUIRE:
    if (!total_property(r->first.kind) || r->second.kind != SG_EFFECT_NONE)
      return false;
    break;
  case SG_EFFECT_REQUIRE_PRIOR_RETURN:
  case SG_EFFECT_REQUIRE_PRIOR_FAILURE:
    if (r->first.kind == SG_EFFECT_COMMAND_FILE_OPERAND)
      return r->second.kind == SG_EFFECT_COMMAND_FILE_OPERAND &&
             !r->first.path && !r->second.path &&
             r->join == SG_EFFECT_JOIN_FILE && valid_clause(&r->second);
    return r->first.kind == SG_EFFECT_COMMAND && r->first.owner_policy &&
           r->second.kind == SG_EFFECT_COMMAND && r->second.owner_policy &&
           !r->join && valid_clause(&r->second);
  case SG_EFFECT_REQUIRE_PRIOR_SUCCESS:
    if (r->first.kind == SG_EFFECT_COMMAND_FILE_OPERAND)
      return !r->first.path && !r->second.path &&
             r->second.kind == SG_EFFECT_COMMAND_FILE_OPERAND &&
             r->join == SG_EFFECT_JOIN_FILE && valid_clause(&r->second);
    return r->first.kind == SG_EFFECT_COMMAND && r->first.owner_policy &&
           r->second.kind == SG_EFFECT_COMMAND && r->second.owner_policy &&
           !r->join && valid_clause(&r->second);
  default:
    return false;
  }
  if (r->second.kind == SG_EFFECT_NONE)
    return unary_effect_rule(r);
  if (!valid_clause(&r->second) || !r->join)
    return false;
  if (r->join == SG_EFFECT_JOIN_SCOPE)
    return true;
  if (r->join & ~(SG_EFFECT_JOIN_OWNER | SG_EFFECT_JOIN_FILE |
                  SG_EFFECT_JOIN_PEER_TO_OWNER))
    return false;
  if ((r->join & SG_EFFECT_JOIN_FILE) &&
      (!file_kind(r->first.kind) || !file_kind(r->second.kind)))
    return false;
  return !(r->join & SG_EFFECT_JOIN_PEER_TO_OWNER) || pipe_kind(r->first.kind);
}

static int id_cmp(const void *pa, const void *pb) {
  const sg_effect_step_t *a = pa, *b = pb;
  return (a->rule.id > b->rule.id) - (a->rule.id < b->rule.id);
}

static int step_cmp(const void *pa, const void *pb) {
  const sg_effect_step_t *a = pa, *b = pb;
  return a->rank == b->rank ? id_cmp(pa, pb) : b->rank - a->rank;
}

/* Keep the model pool after the sortable steps. Sorting moves references,
 * not the compiled model objects they reference. */
_Static_assert(_Alignof(sg_effect_step_t) >=
                   _Alignof(sg_effect_operand_model_t),
               "model pool alignment");
_Static_assert(offsetof(sg_effect_plan_t, steps) == sizeof(sg_effect_plan_t),
               "plan header has no padding after its flexible array offset");

_Static_assert(_Alignof(sg_effect_operand_model_t) >=
                   _Alignof(sg_effect_clause_t),
               "extra clause pool alignment");

static size_t operand_text_bytes(const sg_effect_operand_model_t *m) {
  return m->command.length + m->file_prefix.length + m->no_file.length +
         m->unresolved_prefix.length + m->helper_window_marker.length +
         m->helper_second_path_prefix.length + m->window_value_options.length +
         m->helper_data_marker.length + m->helper_data_value_options.length +
         m->decimal_units.length + m->setting_marker_values.length +
         m->decimal_unbounded_values.length +
         m->setting_fallback_markers.length + m->setting_opaque_markers.length +
         m->setting_opaque_value_options.length;
}

static SHELL_NONNULL(1, 2) bool equal_operand_model(
    const sg_effect_operand_model_t *a, const sg_effect_operand_model_t *b) {
  return a == b ||
         (a->shape_policy == b->shape_policy && a->argument == b->argument &&
          a->from_end == b->from_end &&
          a->data_window_offset == b->data_window_offset &&
          a->strip_key_suffix == b->strip_key_suffix &&
          a->lexical_absolute_route_key == b->lexical_absolute_route_key &&
          a->route_key_relative_to_invocation ==
              b->route_key_relative_to_invocation &&
          a->maximum_fraction_digits == b->maximum_fraction_digits &&
          a->setting_equals_only == b->setting_equals_only &&
          a->setting_explicit_over_opaque == b->setting_explicit_over_opaque &&
          a->setting_stop_at_operand == b->setting_stop_at_operand &&
          a->window_positional_data == b->window_positional_data &&
          a->window_stop_at_double_dash == b->window_stop_at_double_dash &&
          a->window_short_option_clusters == b->window_short_option_clusters &&
          a->helper_data_stop_at_operand == b->helper_data_stop_at_operand &&
          a->helper_file_relative_to_invocation ==
              b->helper_file_relative_to_invocation &&
          a->helper_data_positional == b->helper_data_positional &&
          a->helper_data_stop_at_double_dash ==
              b->helper_data_stop_at_double_dash &&
          a->helper_data_short_option_clusters ==
              b->helper_data_short_option_clusters &&
          a->setting_allowed_prefixes == b->setting_allowed_prefixes &&
          a->setting_empty_is_value == b->setting_empty_is_value &&
          equal_operand_bytes(a->command, b->command) &&
          equal_operand_bytes(a->file_prefix, b->file_prefix) &&
          equal_operand_bytes(a->no_file, b->no_file) &&
          equal_operand_bytes(a->unresolved_prefix, b->unresolved_prefix) &&
          equal_operand_bytes(a->helper_window_marker,
                              b->helper_window_marker) &&
          equal_operand_bytes(a->helper_second_path_prefix,
                              b->helper_second_path_prefix) &&
          equal_operand_bytes(a->window_value_options,
                              b->window_value_options) &&
          equal_operand_bytes(a->helper_data_marker, b->helper_data_marker) &&
          equal_operand_bytes(a->helper_data_value_options,
                              b->helper_data_value_options) &&
          equal_operand_bytes(a->decimal_units, b->decimal_units) &&
          equal_operand_bytes(a->decimal_unbounded_values,
                              b->decimal_unbounded_values) &&
          equal_operand_bytes(a->setting_marker_values,
                              b->setting_marker_values) &&
          equal_operand_bytes(a->setting_fallback_markers,
                              b->setting_fallback_markers) &&
          equal_operand_bytes(a->setting_opaque_markers,
                              b->setting_opaque_markers) &&
          equal_operand_bytes(a->setting_opaque_value_options,
                              b->setting_opaque_value_options));
}

static void copy_operand_bytes(sg_effect_operand_bytes_t *span, char **dst) {
  if (span->length) {
    memcpy(*dst, span->data, span->length);
    span->data = *dst;
    *dst += span->length;
  }
}

/* Restrictive unary CWD clauses judge invocation context, not syntax
 * on a skipped branch. Pair joins retain their separate scope semantics. */
static SHELL_NONNULL(1) bool unary_cwd_match_rule(
    const sg_effect_rule_t *rule) {
  return cwd_kind(rule->first.kind) && rule->second.kind == SG_EFFECT_NONE &&
         !rule->join &&
         (rule->action == SG_EFFECT_DENY_IF ||
          rule->action == SG_EFFECT_RESTRICT_ON_MATCH);
}

/* A step is immutable after installation. Choose its analysis queries
 * once; evaluating the policy still builds each needed index lazily. */
static SHELL_NONNULL(1) uint16_t flow_queries(const sg_effect_rule_t *rule) {
  if (rule->first.kind == SG_EFFECT_EDITOR_OPTION_WRITE ||
      rule->first.kind == SG_EFFECT_COMMAND_EDITOR_OPTION_STATE)
    return SG_FLOW_UNARY_COMMAND;
  if (pipeline_member_pair_action(rule->action))
    return SG_FLOW_PIPE_FAILURE;
  if (passive_pipeline_open_rule(rule))
    return SG_FLOW_PASSIVE_PIPE_OPEN;
  if (file_observation_kind(rule->second.kind) ||
      prior_pipeline_role_kind(rule->second.kind))
    return SG_FLOW_PRIOR;
  if (batch_invocation_verification(rule))
    return SG_FLOW_OPEN_KEY_PRIOR;
  bool input_open = rule->first.kind == SG_EFFECT_INPUT_OPEN;
  if (total_command_budget_action(rule->action) ||
      proved_path_budget_action(rule->action) ||
      proved_command_key_budget_action(rule->action) ||
      (rule->first.kind == SG_EFFECT_COMMAND_HELPER_KEY &&
       rule->action == SG_EFFECT_REQUIRE_BOUNDED_ATTEMPTS) ||
      ((rule->action == SG_EFFECT_REQUIRE_BOUNDED_ATTEMPTS ||
        distinct_target_cap(rule->action)) &&
       rule->command_budget_phase != SG_EFFECT_COMMAND_BUDGET_INVOCATION) ||
      (pathname_budget_kind(rule->first.kind) &&
       open_budget_action(rule->action)) ||
      (rule->first.kind == SG_EFFECT_COMMAND_FILE_TAIL &&
       open_budget_action(rule->action)) ||
      (rule->action == SG_EFFECT_REQUIRE_TOTAL_PATH_ATTEMPTS &&
       (rule->first.kind == SG_EFFECT_COMMAND_FILE_OPERAND ||
        rule->first.kind == SG_EFFECT_AUX_FD_FILE_SLOT ||
        route_binding_kind(rule->first.kind))))
    return SG_FLOW_OPEN_BUDGET;
  if (setup_path_selector_kind(rule->first.kind) &&
      prior_return_action(rule->action) && open_verifier_role(&rule->second))
    return SG_FLOW_OPEN_KEY_PRIOR;
  if (setup_path_selector_kind(rule->first.kind) &&
      rule->action == SG_EFFECT_REQUIRE_FRESH_FILE_CAPTURED)
    return SG_FLOW_OPEN_KEY_PRIOR;
  if (input_open || output_open_kind(rule->first.kind)) {
    if (open_budget_action(rule->action))
      return SG_FLOW_OPEN_BUDGET;
    if (rule->action == SG_EFFECT_REQUIRE_CLEANUP_ATTEMPT)
      return SG_FLOW_CLEANUP;
    uint16_t query = input_open ? SG_FLOW_INPUT_OPEN : SG_FLOW_OUTPUT_OPEN;
    return prior_return_action(rule->action) ? query | SG_FLOW_PRIOR : query;
  }
  if (umask_kind(rule->first.kind))
    return SG_FLOW_UMASK;
  if (setup_limit_kind(rule->first.kind))
    return SG_FLOW_SETUP_LIMIT;
  if (unary_env_kind(rule->first.kind))
    return SG_FLOW_UNARY_ENV;
  if (declared_setting_kind(rule->first.kind) || layered_setting_rule(rule) ||
      (rule->action == SG_EFFECT_DENY_IF &&
       helper_last_setting_kind(rule->first.kind)))
    return SG_FLOW_DECLARED_SETTING;
  if (unary_cwd_match_rule(rule) || operand_pair_requirement(rule->action) ||
      launch_disjoint_kind(rule->first.kind) ||
      launch_file_requirement_kind(rule->first.kind) ||
      helper_root_target_kind(rule->first.kind) ||
      (launch_cwd_file_kind(rule->first.kind) &&
       (rule->action == SG_EFFECT_REQUIRE ||
        rule->action == SG_EFFECT_DENY_IF)) ||
      launch_route_class_kind(rule->first.kind) ||
      launch_output_mode_tree_kind(rule->first.kind) ||
      (rule->action == SG_EFFECT_DENY_IF &&
       route_binding_kind(rule->first.kind)))
    return SG_FLOW_UNARY_COMMAND;
  if (scoped_origin_rule(rule))
    return SG_FLOW_SCOPED_ORIGIN;
  if (file_tree_requirement_kind(rule->first.kind) ||
      operand_file_binding_kind(rule->first.kind) ||
      scoped_path_tail_kind(rule->first.kind) ||
      marked_data_kind(rule->first.kind) ||
      rule->first.kind == SG_EFFECT_COMMAND_ARG_TAIL_NO_PREFIX ||
      rule->first.kind == SG_EFFECT_COMMAND_EXPLICIT_EXECUTABLE_PATH_IS ||
      rule->first.kind == SG_EFFECT_COMMAND_EXPLICIT_EXECUTABLE_PATH_IN_TREES ||
      numeric_argv_bounds(rule->first.kind) ||
      soft_limit_kind(rule->first.kind) ||
      protected_parameter_kind(rule->first.kind) ||
      literal_source_kind(rule->first.kind) ||
      helper_proof_only_kind(rule->first.kind) ||
      destination_kind(rule->first.kind))
    return SG_FLOW_UNARY_COMMAND;
  switch (rule->action) {
  case SG_EFFECT_REQUIRE_PRIOR_RETURN:
  case SG_EFFECT_REQUIRE_PRIOR_FAILURE:
  case SG_EFFECT_REQUIRE_PRIOR_SUCCESS:
    return rule->first.kind == SG_EFFECT_COMMAND ? SG_FLOW_PRIOR
                                                 : SG_FLOW_KEYED_PAIR;
  case SG_EFFECT_REQUIRE_NO_SHARED_KEY_ROUTE:
  case SG_EFFECT_REQUIRE_DISJOINT_COMMAND_ROUTES:
  case SG_EFFECT_DENY_IF_SHARED_COMMAND_ROUTE:
  case SG_EFFECT_DENY_IF_SHARED_KEY_ROUTE:
  case SG_EFFECT_REQUIRE_FRESH_KEY:
    return SG_FLOW_KEYED_PAIR;
  case SG_EFFECT_REQUIRE_CLEANUP_ATTEMPT:
  case SG_EFFECT_REQUIRE_CLEANUP_AFTER_CREATOR_RETURN:
  case SG_EFFECT_REQUIRE_CLEANUP_AFTER_CREATOR_FAILURE:
    return SG_FLOW_CLEANUP;
  case SG_EFFECT_REQUIRE_SINGLE_FILE_TARGET:
  case SG_EFFECT_REQUIRE_AT_MOST_TWO_FILE_TARGETS:
  case SG_EFFECT_REQUIRE_AT_MOST_THREE_FILE_TARGETS:
  case SG_EFFECT_REQUIRE_NO_FILE_RETRY:
  case SG_EFFECT_REQUIRE_NO_COMMAND_RETRY:
  case SG_EFFECT_REQUIRE_AT_MOST_TWO_ATTEMPTS:
  case SG_EFFECT_REQUIRE_BOUNDED_ATTEMPTS:
    return SG_FLOW_ROUTE;
  case SG_EFFECT_REQUIRE_PIPELINE_NORMAL_SUCCESS:
  case SG_EFFECT_DENY_IF_PIPELINE_NORMAL_FAILURE:
  case SG_EFFECT_REQUIRE_PIPELINE_NORMAL_FAILURE:
  case SG_EFFECT_DENY_IF_PIPELINE_NORMAL_SUCCESS:
  case SG_EFFECT_REQUIRE_PIPE_FAILURE_STATUS:
  case SG_EFFECT_REQUIRE_PIPE_SETUP_FAILURE_STATUS:
  case SG_EFFECT_DENY_IF_PIPE_FAILURE_MASKED:
  case SG_EFFECT_DENY_IF_PIPE_SETUP_FAILURE_MASKED:
    return SG_FLOW_PIPE_FAILURE;

  case SG_EFFECT_REQUIRE_FRESH_FILE:
  case SG_EFFECT_REQUIRE_FRESH_FILE_CAPTURED:
    return SG_FLOW_KEYED_PAIR;
  case SG_EFFECT_REQUIRE:
    if (destination_kind(rule->first.kind) ||
        file_requirement_kind(rule->first.kind) ||
        launch_requirement_kind(rule->first.kind) ||
        argv_property_kind(rule->first.kind))
      return SG_FLOW_UNARY_COMMAND;
    return 0;
  default:
    return 0;
  }
}

/* Pipeline steps use the same byte as route variants. Bit zero selects
 * the failure phase; bit one selects proof rather than possibility. */
enum {
  SG_PIPE_SETUP = 1u,
  SG_PIPE_PROVED = 2u,
  SG_PIPE_COMPLETION = 4u,
  SG_PIPE_FORBID_SUCCESS = 8u,
  SG_PIPE_MEMBER_PAIR = 16u,
  SG_PIPE_REQUIRE_PEER = 32u,
  SG_PIPE_QUERY_COUNT = (SG_PIPE_SETUP | SG_PIPE_PROVED) + 1u,
};
_Static_assert(SHELL_FLOW_PIPELINE_RAW_FAILURE == 0 &&
                   (unsigned)SHELL_FLOW_PIPELINE_SETUP_FAILURE == SG_PIPE_SETUP,
               "pipeline phase plan encoding");

static uint8_t compiled_pipeline_query(sg_effect_action_t action) {
  switch (action) {
  case SG_EFFECT_REQUIRE_PIPE_MEMBER_PHASE_WITNESS:
    return SG_PIPE_MEMBER_PAIR | SG_PIPE_REQUIRE_PEER;
  case SG_EFFECT_REQUIRE_PIPE_MEMBER_FAILURE_STATUS:
    return SG_PIPE_MEMBER_PAIR;
  case SG_EFFECT_DENY_IF_PIPE_MEMBER_FAILURE_MASKED:
    return SG_PIPE_MEMBER_PAIR | SG_PIPE_PROVED;
  case SG_EFFECT_REQUIRE_PIPELINE_NORMAL_SUCCESS:
    return SG_PIPE_COMPLETION;
  case SG_EFFECT_DENY_IF_PIPELINE_NORMAL_FAILURE:
    return SG_PIPE_COMPLETION | SG_PIPE_PROVED;
  case SG_EFFECT_REQUIRE_PIPELINE_NORMAL_FAILURE:
    return SG_PIPE_COMPLETION | SG_PIPE_FORBID_SUCCESS;
  case SG_EFFECT_DENY_IF_PIPELINE_NORMAL_SUCCESS:
    return SG_PIPE_COMPLETION | SG_PIPE_PROVED | SG_PIPE_FORBID_SUCCESS;
  case SG_EFFECT_REQUIRE_PIPE_SETUP_FAILURE_STATUS:
    return SG_PIPE_SETUP;
  case SG_EFFECT_DENY_IF_PIPE_FAILURE_MASKED:
    return SG_PIPE_PROVED;
  case SG_EFFECT_DENY_IF_PIPE_SETUP_FAILURE_MASKED:
    return SG_PIPE_SETUP | SG_PIPE_PROVED;
  default:
    return 0;
  }
}

/* Called after the rank/ID sort. Different ranks, queries or selectors
 * must remain in their original order. Counts exclude the first step. */
static SHELL_NONNULL(1) uint8_t
    pipeline_peer_phases(const sg_effect_rule_t *r) {
  return r->pipeline_peer_phases ? r->pipeline_peer_phases
                                 : SG_EFFECT_PIPE_PEER_RAW_SUCCESS |
                                       (r->pipeline_peer_raw_return
                                            ? SG_EFFECT_PIPE_PEER_RAW_FAILURE
                                            : 0);
}

static SHELL_NONNULL(1) uint8_t
    pipeline_trigger_phases(const sg_effect_rule_t *r) {
  return r->pipeline_trigger_phases ? r->pipeline_trigger_phases
         : r->pipeline_completion_phase ==
                 SG_EFFECT_PIPELINE_AFTER_SETUP_FAILURE
             ? SG_EFFECT_PIPE_PEER_SETUP_FAILURE
             : SG_EFFECT_PIPE_PEER_RAW_FAILURE;
}

static SHELL_NONNULL(1) uint8_t
    pipeline_pair_outcomes(const sg_effect_rule_t *r) {
  return r->pipeline_pair_outcomes ? r->pipeline_pair_outcomes
                                   : SHELL_STATUS_EITHER;
}

static SHELL_NONNULL(1, 2) bool same_pipeline_open_scope(
    const sg_effect_clause_t *a, const sg_effect_clause_t *b) {
  return a->path_open_modes == b->path_open_modes &&
         a->pipeline_open_descriptor_plus_one ==
             b->pipeline_open_descriptor_plus_one &&
         scope_path_match(a) == scope_path_match(b) &&
         a->setup_path_at_open_cwd == b->setup_path_at_open_cwd &&
         a->path_length == b->path_length &&
         (!a->path_length || !memcmp(a->path, b->path, a->path_length));
}

static SHELL_NONNULL(1, 2) bool same_argv_property(const sg_effect_clause_t *a,
                                                   const sg_effect_clause_t *b);

static SHELL_NONNULL(1, 2) bool same_pipeline_selector(
    const sg_effect_clause_t *a, const sg_effect_clause_t *b) {
  return a->kind == b->kind && a->owner_policy == b->owner_policy &&
         (!pipeline_open_stage_kind(a->kind) ||
          same_pipeline_open_scope(a, b)) &&
         ((!pipeline_helper_selector(a) && !pipeline_helper_selector(b)) ||
          same_argv_property(a, b));
}

static SHELL_NONNULL(1,
                     2) bool same_pipeline_run(const sg_effect_step_t *head,
                                               const sg_effect_step_t *next) {
  if (!(next->flow_queries & SG_FLOW_PIPE_FAILURE) ||
      next->rank != head->rank || next->rule.outcome != head->rule.outcome ||
      next->pipeline_query != head->pipeline_query ||
      (head->pipeline_query & SG_PIPE_COMPLETION) ||
      !same_pipeline_selector(&next->rule.first, &head->rule.first))
    return false;
  if (!(head->pipeline_query & SG_PIPE_MEMBER_PAIR))
    return head->rule.first.kind == SG_EFFECT_COMMAND ||
           head->rule.first.kind == SG_EFFECT_COMMAND_ARGV_TAIL;
  return same_pipeline_selector(&next->rule.second, &head->rule.second) &&
         next->rule.pipeline_peer_order == head->rule.pipeline_peer_order &&
         pipeline_trigger_phases(&next->rule) ==
             pipeline_trigger_phases(&head->rule) &&
         pipeline_peer_phases(&next->rule) ==
             pipeline_peer_phases(&head->rule) &&
         pipeline_pair_outcomes(&next->rule) ==
             pipeline_pair_outcomes(&head->rule);
}

_Static_assert(SG_EFFECT_MAX_RULES <= UINT16_MAX, "pipeline run count");
_Static_assert(SG_EFFECT_MAX_RULES *SHELL_DEP_MAX_NODES <= UINT32_MAX,
               "pipeline pair census charge");

static SHELL_NONNULL(1) void prepare_pipeline_runs(sg_effect_plan_t *plan) {
  size_t emitted = 0;
  for (size_t first = 0; first < plan->count;) {
    sg_effect_step_t *head = &plan->steps[first];
    size_t end = first + 1u;
    if (head->flow_queries & SG_FLOW_PIPE_FAILURE) {
      while (end < plan->count && same_pipeline_run(head, &plan->steps[end]))
        ++end;
      head->pipeline_repeat = (uint16_t)(end - first - 1u);
    }
    if (emitted != first)
      plan->steps[emitted] = *head;
    ++emitted;
    first = end;
  }
  /* Borrowed clauses and compiled operands stay in the original trailing
   * allocation. Only the sorted, executable prefix becomes shorter. */
  plan->count = emitted;
}

/* Only a step with SG_FLOW_ROUTE uses this selector. */
static SHELL_NONNULL(1) route_query_t
    compiled_route_query(const sg_effect_rule_t *rule) {
  switch (rule->action) {
  case SG_EFFECT_REQUIRE_SINGLE_FILE_TARGET:
    return ROUTE_LABEL_DISTINCT;
  case SG_EFFECT_REQUIRE_AT_MOST_TWO_FILE_TARGETS:
    return ROUTE_LABEL_DISTINCT_TWO;
  case SG_EFFECT_REQUIRE_AT_MOST_THREE_FILE_TARGETS:
    return ROUTE_LABEL_DISTINCT_THREE;
  case SG_EFFECT_REQUIRE_AT_MOST_TWO_ATTEMPTS:
    return ROUTE_LABEL_REPEAT_TWO;
  case SG_EFFECT_REQUIRE_BOUNDED_ATTEMPTS:
    return (route_query_t)(ROUTE_LABEL_REPEAT + rule->max_attempts - 1u);
  default:
    return ROUTE_LABEL_REPEAT;
  }
}

/* Only validated plan clauses reach this boundary. A literal assignment
 * always has a separator and both environment name forms have a width bound. */
_Static_assert(SG_EFFECT_MAX_OPERAND_TEXT <= UINT16_MAX,
               "compiled environment name length");
static SHELL_NONNULL(1) uint16_t
    compiled_environment_name_length(const sg_effect_clause_t *clause) {
  if (cwd_env_path_list_kind(clause->kind))
    return (uint16_t)clause->environment_name_length;
  if (env_literal_kind(clause->kind) || env_path_list_kind(clause->kind)) {
    const char *name = clause->environment_assignment;
    const char *equals =
        memchr(name, '=', clause->environment_assignment_length);
    return (uint16_t)(equals - name);
  }
  return clause->kind == SG_EFFECT_COMMAND_ENV_PREFIX ||
                 env_absence_kind(clause->kind) ||
                 env_workspace_kind(clause->kind)
             ? (uint16_t)clause->environment_name_length
             : 0;
}

/* Bounded individually by clause validation; aggregation checks overflow
 * against the plan byte count before allocation. */
static SHELL_NONNULL(1, 2) size_t
    compiled_clause_bytes(const sg_effect_clause_t *clause, size_t *models) {
  size_t text =
      numeric_argv_bounds(clause->kind) || soft_limit_kind(clause->kind)
          ? 0
          : clause->path_length;
  if (!clause->operand_model)
    return text;
  ++*models;
  return text + sizeof(*clause->operand_model) +
         operand_text_bytes(clause->operand_model);
}

/* Copy one validated clause into the immutable plan's shared pools. The
 * command policies remain borrowed; all declarative text is plan-owned. */
static SHELL_NONNULL(1, 2, 3) void compile_clause(
    sg_effect_clause_t *c, sg_effect_operand_model_t **next_model,
    char **next_text) {
  if (c->operand_model) {
    sg_effect_operand_model_t *model = (*next_model)++;
    *model = *c->operand_model;
    copy_operand_bytes(&model->command, next_text);
    copy_operand_bytes(&model->file_prefix, next_text);
    copy_operand_bytes(&model->no_file, next_text);
    copy_operand_bytes(&model->unresolved_prefix, next_text);
    copy_operand_bytes(&model->helper_window_marker, next_text);
    copy_operand_bytes(&model->helper_second_path_prefix, next_text);
    copy_operand_bytes(&model->window_value_options, next_text);
    copy_operand_bytes(&model->helper_data_marker, next_text);
    copy_operand_bytes(&model->helper_data_value_options, next_text);
    copy_operand_bytes(&model->decimal_units, next_text);
    copy_operand_bytes(&model->decimal_unbounded_values, next_text);
    copy_operand_bytes(&model->setting_marker_values, next_text);
    copy_operand_bytes(&model->setting_fallback_markers, next_text);
    copy_operand_bytes(&model->setting_opaque_markers, next_text);
    copy_operand_bytes(&model->setting_opaque_value_options, next_text);
    c->operand_model = model;
  }
  if (!numeric_argv_bounds(c->kind) && c->path) {
    memcpy(*next_text, c->path, c->path_length);
    c->path = *next_text;
    *next_text += c->path_length;
  }
}

/* Both plan passes skip the duplicate path for this validated role. */
static SHELL_NONNULL(1) bool cleanup_shares_exact_path(
    const sg_effect_rule_t *rule) {
  return rule->action == SG_EFFECT_REQUIRE_CLEANUP_ATTEMPT &&
         (output_open_kind(rule->first.kind) ||
          rule->first.kind == SG_EFFECT_INPUT_OPEN) &&
         rule->second.kind == SG_EFFECT_COMMAND_FILE_OPERAND &&
         exact_open_scope(&rule->first);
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
  size_t models = 0, invalidators = 0;
  for (size_t i = 0; i < count; ++i) {
    if (!valid_rule(&rules[i]) ||
        (rules[i].first.operand_model &&
         rules[i].first.operand_model->setting_fallback_markers.length &&
         !layered_setting_rule(&rules[i])))
      return SG_ERR_INVALID;
    size_t n = compiled_clause_bytes(&rules[i].first, &models) +
               rules[i].pipe_environment_classes.length +
               rules[i].pipe_environment_pairs.length;
    sg_effect_clause_t second = rules[i].second;
    if (cleanup_shares_exact_path(&rules[i])) {
      second.path = NULL;
      second.path_length = 0;
    }
    n += compiled_clause_bytes(&second, &models);
    if (rules[i].invalidator) {
      ++invalidators;
      n += sizeof(sg_effect_clause_t) +
           compiled_clause_bytes(rules[i].invalidator, &models);
    }
    if (n > SIZE_MAX - bytes)
      return SG_ERR_INVALID;
    bytes += n;
  }
  sg_effect_plan_t *plan = malloc(bytes);
  if (!plan)
    return SG_ERR_MEMORY;
  plan->count = count;
  plan->soft_launch_limits = plan->hard_launch_limits = 0;
  plan->cpu_limit_relation = false;
  plan->launch_captures = 0;
  plan->pipeline_proof_phases = 0;
  plan->setup_umask = plan->umask_cover_violations = false;
  plan->setup_limit_resources = 0;
  plan->file_projection_reuse = false;
  plan->exact_environment = false;
  plan->source_origins = false;
  plan->scalar_origins = false;
  plan->env_cache_width = 2;
  bool saw_file_requirement = false;
  sg_effect_operand_model_t *model =
      (sg_effect_operand_model_t *)(plan->steps + count);
  sg_effect_clause_t *extra = (sg_effect_clause_t *)(model + models);
  char *paths = (char *)(extra + invalidators);
  for (size_t i = 0; i < count; ++i) {
    sg_effect_step_t *step = &plan->steps[i];
    step->rule = rules[i];
    plan->source_origins |= protected_parameter_kind(step->rule.first.kind) ||
                            literal_source_kind(step->rule.first.kind);
    plan->scalar_origins |= protected_parameter_kind(step->rule.first.kind);
    if (file_requirement_kind(step->rule.first.kind) ||
        origin_file_operand_scope_kind(step->rule.second.kind)) {
      plan->file_projection_reuse |= saw_file_requirement;
      saw_file_requirement = true;
    }
    if (step->rule.first.kind == SG_EFFECT_FILE_SETUP_UMASK)
      plan->setup_umask = true;
    if (umask_kind(step->rule.first.kind))
      plan->umask_cover_violations |= step->rule.first.umask_cover_violations;
    shell_flow_soft_limit_resource_t resource =
        setup_limit_resource(step->rule.first.kind);
    if (resource != SHELL_FLOW_SOFT_LIMIT_COUNT) {
      plan->setup_limit_resources |= UINT32_C(1) << resource;
      plan->launch_captures |= setup_limit_captures(&step->rule.first);
    } else {
      resource = soft_limit_resource(step->rule.first.kind);
      if (resource != SHELL_FLOW_SOFT_LIMIT_COUNT) {
        uint32_t bit = UINT32_C(1) << resource;
        plan->cpu_limit_relation |= step->rule.first.cpu_soft_equals_hard;
        if (step->rule.first.resource_hard_limit)
          plan->hard_launch_limits |= bit;
        else
          plan->soft_launch_limits |= bit;
      }
    }
    plan->launch_captures |= open_budget_captures(&step->rule.first) |
                             background_open_captures(step->rule.action);
    if (pipeline_open_stage_kind(step->rule.second.kind))
      plan->launch_captures |= open_budget_captures(&step->rule.second);
    if (plan->setup_umask || step->rule.metadata_reset_on_output ||
        step->rule.action == SG_EFFECT_REQUIRE_FRESH_FILE_CAPTURED)
      plan->launch_captures |= SG_CAPTURE_OUTPUT_OPENS;
    if (launch_file_kind(step->rule.first.kind) ||
        launch_file_kind(step->rule.second.kind) ||
        (step->rule.invalidator &&
         auxiliary_route_binding_kind(step->rule.invalidator->kind)) ||
        env_workspace_auxiliary_list_kind(step->rule.first.kind) ||
        step->rule.first.kind == SG_EFFECT_COMMAND_AUX_FILE_IS_ENV_PATH)
      plan->launch_captures |= SG_CAPTURE_LAUNCH_AUX;
    if (step->rule.first.kind == SG_EFFECT_AUX_FD_FILE_IS_OPERAND ||
        step->rule.second.kind == SG_EFFECT_AUX_FD_FILE_IS_OPERAND ||
        step->rule.first.kind == SG_EFFECT_AUX_FD_PEER_FILES_DISTINCT ||
        step->rule.first.kind == SG_EFFECT_AUX_FD_FILES_PAIRWISE_DISTINCT ||
        auxiliary_route_binding_kind(step->rule.first.kind) ||
        auxiliary_route_binding_kind(step->rule.second.kind))
      plan->launch_captures |= SG_CAPTURE_LAUNCH_AUX;
    if (step->rule.first.kind == SG_EFFECT_AUX_FD_STDIO_FILES_DISTINCT)
      plan->launch_captures |=
          SG_CAPTURE_LAUNCH_AUX | (step->rule.first.auxiliary_peer_descriptor
                                       ? SG_CAPTURE_LAUNCH_OUTPUT_FILES
                                       : SG_CAPTURE_LAUNCH_STDIN);
    const sg_effect_clause_t *workspace_roles[2] = {&step->rule.first,
                                                    &step->rule.second};
    for (unsigned role = 0; role < 2; ++role) {
      const sg_effect_clause_t *scope = workspace_roles[role];
      if (scope->kind != SG_EFFECT_COMMAND_DESCRIPTOR_FILE_IN_OPERAND_TREE)
        continue;
      unsigned fd = scope->workspace_descriptor;
      plan->launch_captures |= fd >= SHELL_DEP_LAUNCH_FD_FIRST
                                   ? SG_CAPTURE_LAUNCH_AUX
                               : fd ? SG_CAPTURE_LAUNCH_OUTPUT_FILES
                                    : SG_CAPTURE_LAUNCH_STDIN;
    }
    plan->launch_captures |= rule_launch_scope_open_captures(&step->rule);
    if (step->rule.first.kind ==
        SG_EFFECT_COMMAND_HELPER_WRAPPER_AUX_LACKS_FILE_IN_TREE)
      plan->launch_captures |= SG_CAPTURE_LAUNCH_AUX;
    if (step->rule.first.kind ==
            SG_EFFECT_COMMAND_HELPER_WRAPPER_DESCRIPTOR_ROUTES ||
        step->rule.first.kind ==
            SG_EFFECT_COMMAND_HELPER_WRAPPER_STDIO_FILE_IN_TREE)
      plan->launch_captures |= step->rule.first.wrapper_route_descriptor
                                   ? SG_CAPTURE_LAUNCH_OUTPUT_FILES
                                   : SG_CAPTURE_LAUNCH_STDIN;
    if (stdin_requirement_kind(step->rule.first.kind) ||
        launch_input_binding_kind(step->rule.second.kind) ||
        step->rule.second.kind == SG_EFFECT_COMMAND_STDIN_ROUTES ||
        step->rule.first.kind == SG_EFFECT_COMMAND_STDIN_FILE_IS_OPERAND ||
        step->rule.second.kind == SG_EFFECT_COMMAND_STDIN_FILE_IS_OPERAND ||
        env_workspace_input_kind(step->rule.first.kind) ||
        step->rule.first.kind == SG_EFFECT_COMMAND_STDIN_OUTPUT_FILES_DISTINCT)
      plan->launch_captures |= SG_CAPTURE_LAUNCH_STDIN;
    if (step->rule.first.kind == SG_EFFECT_COMMAND_OUTPUTS_SEPARATE)
      plan->launch_captures |= SG_CAPTURE_LAUNCH_OUTPUT_RELATION;
    if (launch_output_file_kind(step->rule.first.kind) ||
        launch_output_binding_kind(step->rule.second.kind) ||
        launch_output_mode_tree_kind(step->rule.second.kind) ||
        step->rule.second.kind == SG_EFFECT_COMMAND_OUTPUT_ROUTES ||
        (step->rule.invalidator &&
         launch_output_binding_kind(step->rule.invalidator->kind)) ||
        step->rule.first.kind == SG_EFFECT_COMMAND_OUTPUT_FILE_IS_OPERAND ||
        step->rule.second.kind == SG_EFFECT_COMMAND_OUTPUT_FILE_IS_OPERAND ||
        env_workspace_output_kind(step->rule.first.kind) ||
        step->rule.first.kind ==
            SG_EFFECT_COMMAND_STDIN_OUTPUT_FILES_DISTINCT ||
        step->rule.first.kind == SG_EFFECT_COMMAND_STDOUT_STDERR_FILES_DISTINCT)
      plan->launch_captures |= SG_CAPTURE_LAUNCH_OUTPUT_FILES;
    if (step->rule.first.relative_environment_root) {
      sg_effect_kind_t kind = step->rule.first.kind;
      if (env_workspace_input_kind(kind) ||
          kind == SG_EFFECT_COMMAND_AUX_FILE_IS_ENV_PATH)
        plan->launch_captures |= SG_CAPTURE_INPUT_OPENS;
      if (env_workspace_output_kind(kind) ||
          kind == SG_EFFECT_COMMAND_AUX_FILE_IS_ENV_PATH)
        plan->launch_captures |= SG_CAPTURE_OUTPUT_OPENS;
    }
    bool layered = layered_setting_rule(&step->rule);
    bool exact_env = layered || exact_env_kind(step->rule.first.kind);
    plan->exact_environment |= exact_env;
    if (env_absence_kind(step->rule.first.kind) || exact_env)
      plan->launch_captures |= SG_CAPTURE_LAUNCH_ENV;
    step->rank = sg_verdict_rank(step->rule.outcome);
    step->flow_queries = flow_queries(&step->rule);
    if (step->flow_queries & SG_FLOW_PIPE_FAILURE) {
      step->pipeline_query = compiled_pipeline_query(step->rule.action);
      if ((step->pipeline_query & SG_PIPE_PROVED) &&
          !(step->pipeline_query &
            (SG_PIPE_COMPLETION | SG_PIPE_MEMBER_PAIR)) &&
          (step->rule.first.kind == SG_EFFECT_COMMAND ||
           step->rule.first.kind == SG_EFFECT_COMMAND_ARGV_TAIL))
        plan->pipeline_proof_phases |=
            1u << (step->pipeline_query & SG_PIPE_SETUP);
    } else {
      step->route_query = (uint8_t)compiled_route_query(&step->rule);
    }
    step->env_profile_count = 0;
    if (step->flow_queries & SG_FLOW_PIPE_FAILURE) {
      step->pipeline_repeat = 0;
    } else if (layered || env_profile_kind(step->rule.first.kind) ||
               step->rule.first.workspace_root_precedence) {
      sg_effect_operand_bytes_t names[ENV_PREFIX_WIDTH];
      const sg_effect_clause_t *clause =
          layered ? &step->rule.second : &step->rule.first;
      const char *profile = clause->environment_precedence;
      size_t length = clause->environment_precedence_length;
      if (effective_env_profile_kind(clause->kind) ||
          setting_env_default_kind(clause->kind))
        length = (size_t)((const char *)memchr(profile, '=', length) - profile);
      size_t n = split_env_profile(profile, length, names);
      step->env_profile_count = (uint8_t)n;
      if (exact_env && n > plan->env_cache_width)
        plan->env_cache_width = (uint8_t)n;
      for (size_t j = 0; j < n; ++j)
        step->env_profile_lengths[j] = (uint16_t)names[j].length;
      if (pipe_env_precedence_rule(&step->rule) &&
          step->rule.second.kind == SG_EFFECT_COMMAND_ENV_PRECEDENCE) {
        sg_effect_operand_bytes_t names_right[ENV_PREFIX_WIDTH];
        size_t right = split_env_profile(
            step->rule.second.environment_precedence,
            step->rule.second.environment_precedence_length, names_right);
        step->env_profile_count |= (uint8_t)(right << 4);
        for (size_t j = 0; j < right; ++j)
          step->pipe_profile_lengths[n + j] = (uint16_t)names_right[j].length;
      }
    } else {
      step->env_name_length =
          compiled_environment_name_length(&step->rule.first);
      if (pipe_env_literal_action(step->rule.action) ||
          pipe_env_equality_action(step->rule.action))
        step->env_profile_lengths[1] =
            compiled_environment_name_length(&step->rule.second);
    }
    compile_clause(&step->rule.first, &model, &paths);
    copy_operand_bytes(&step->rule.pipe_environment_classes, &paths);
    copy_operand_bytes(&step->rule.pipe_environment_pairs, &paths);
    if (cleanup_shares_exact_path(&step->rule)) {
      /* Installation validates any explicitly repeated key, so all exact
       * cleanup forms can borrow the one installed key from the selector. */
      step->rule.second.path = NULL;
      step->rule.second.path_length = 0;
      compile_clause(&step->rule.second, &model, &paths);
      step->rule.second.path = step->rule.first.path;
      step->rule.second.path_length = step->rule.first.path_length;
    } else {
      compile_clause(&step->rule.second, &model, &paths);
    }
    if (step->rule.invalidator) {
      *extra = *step->rule.invalidator;
      compile_clause(extra, &model, &paths);
      /* A fixed freshness consumer provides an exact path. A pre-open
       * verifier's first clause instead scopes a set of lexical paths: the
       * invalidator must keep its own path-free operand projection. */
      if (fresh_file_action(step->rule.action) &&
          step->rule.first.kind == SG_EFFECT_COMMAND_FILE_OPERAND &&
          step->rule.first.path) {
        extra->path = step->rule.first.path;
        extra->path_length = step->rule.first.path_length;
      }
      step->rule.invalidator = extra++;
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
  prepare_pipeline_runs(plan);
  *out = plan;
  return SG_OK;
}

typedef enum { FACT_NO, FACT_UNKNOWN, FACT_YES } fact_truth_t;

typedef enum {
  SHAPE_UNPROVED, /* Must be zero for ordinary, non-operand projections. */
  SHAPE_EXCLUDED,
  SHAPE_MATCHED,
} operand_shape_t;

typedef struct {
  size_t length; /* SIZE_MAX until a field is extracted. */
  uint32_t slot, source_token;
  operand_shape_t shape;
  uint16_t source_field; /* Index within source_token, for source selection. */
  bool after_marker;
} operand_selection_t;

typedef struct {
  uint32_t owner, peer, operand_slot;
  const shell_dep_doc_t *document;
  fact_truth_t certainty;
  operand_shape_t shape;
} effect_fact_t;

typedef struct {
  char data[SG_EFFECT_MAX_PATH + 1]; /* includes room for an operand marker */
  shell_dep_doc_t file;
} operand_storage_t;

static SHELL_NONNULL(1) bool output_edge_appends(const shell_dep_edge_t *edge) {
  return edge->type == SHELL_EDGE_APPEND ||
         (edge->type == SHELL_EDGE_FD_OPEN &&
          (edge->flags & SHELL_DEP_EDGE_FLAG_FD_OPEN_APPEND));
}

/* A direct graph projection, including reached setup-only output opens. An
 * ARG edge is not a read or a write. Descriptor duplication is not an open.
 * Expansion failure publishes no open; an unresolved name is a candidate. */
static bool project(const shell_dep_graph_t *g, uint32_t i,
                    sg_effect_kind_t kind, effect_fact_t *out) {
  const shell_dep_edge_t *e = &g->edges[i];
  if (pipe_kind(kind)) {
    if (e->type != SHELL_EDGE_PIPE)
      return false;
    if (kind != SG_EFFECT_PIPE &&
        (e->target_fd != 0 ||
         e->source_fd != (kind == SG_EFFECT_PIPE_STDOUT_TO_STDIN ? 1u : 2u)))
      return false;
    *out =
        (effect_fact_t){.owner = e->from, .peer = e->to, .certainty = FACT_YES};
    return true;
  }
  unsigned output_lane = nonpipe_output_lane(kind);
  unsigned source_fd = output_lane < 2u ? 2u : 1u;
  if (output_lane != NONPIPE_OUTPUT_ABSENT && (output_lane & 1u)) {
    if (e->type != SHELL_EDGE_WRITE || e->source_fd != source_fd ||
        g->nodes[e->from].type != SHELL_NODE_CMD ||
        g->nodes[e->to].type != SHELL_NODE_FD)
      return false;
    *out = (effect_fact_t){.owner = e->from, .certainty = FACT_YES};
    return true;
  }
  if (kind == SG_EFFECT_INHERITED_STDIN) {
    if (e->type != SHELL_EDGE_READ || e->target_fd != 0 ||
        g->nodes[e->from].type != SHELL_NODE_FD ||
        g->nodes[e->to].type != SHELL_NODE_CMD)
      return false;
    *out = (effect_fact_t){.owner = e->to, .certainty = FACT_YES};
    return true;
  }
  bool input_open = kind == SG_EFFECT_INPUT_OPEN;
  bool read = kind == SG_EFFECT_FILE_READ || input_open;
  if (read ? e->type != (input_open ? SHELL_EDGE_FD_OPEN : SHELL_EDGE_READ)
           : (e->type != SHELL_EDGE_WRITE && e->type != SHELL_EDGE_APPEND &&
              e->type != SHELL_EDGE_FD_OPEN))
    return false;
  if (e->type == SHELL_EDGE_FD_OPEN &&
      (e->flags & SHELL_DEP_EDGE_FLAG_FD_OPEN_DUP))
    return false;
  if (output_lane != NONPIPE_OUTPUT_ABSENT &&
      (e->type == SHELL_EDGE_FD_OPEN || e->source_fd != source_fd ||
       g->nodes[e->from].type != SHELL_NODE_CMD))
    return false;
  if (kind == SG_EFFECT_FILE_OUTPUT_NONAPPEND && output_edge_appends(e))
    return false;
  const shell_dep_node_t *node = &g->nodes[read ? e->from : e->to];
  if (node->type != SHELL_NODE_DOC || node->doc.kind != SHELL_DOC_FILE ||
      (node->doc.flags & SHELL_DEP_DOC_FLAG_EXPANSION_FAILED))
    return false;
  *out = (effect_fact_t){.owner = read ? e->to : e->from,
                         .document = &node->doc,
                         .certainty = FACT_YES};
  return true;
}

/* Shellsplit owns lexical normalization. Every consumer here requires an
 * absolute identity; a known spelling relative to unknown CWD is not one. */
static SHELL_NONNULL(1, 3, 4) bool resolved_effect_path(
    const shell_dep_graph_t *graph, const shell_dep_doc_t *doc,
    char path[SG_EFFECT_MAX_PATH + 1u], shell_dep_file_identity_t *identity) {
  return doc &&
         shell_dep_doc_file_identity_write(graph, doc, path,
                                           SG_EFFECT_MAX_PATH + 1u, identity) &&
         identity->absolute;
}

/* A key belongs to one projected occurrence, including its recorded CWD.
 * Cache unknown as well as known identities. Never key by raw source span. */
#define FILE_KEY_UNREAD (SIZE_MAX - 1u)
#define FILE_KEY_UNKNOWN SIZE_MAX
typedef struct {
  size_t length;
  bool has_parent_component;
  char bytes[SG_EFFECT_MAX_PATH + 1u];
} effect_file_key_t;

static SHELL_NONNULL(1, 3) void resolve_file_key(const shell_dep_graph_t *graph,
                                                 const shell_dep_doc_t *doc,
                                                 effect_file_key_t *key) {
  if (key->length != FILE_KEY_UNREAD)
    return;
  shell_dep_file_identity_t identity;
  if (!resolved_effect_path(graph, doc, key->bytes, &identity)) {
    key->length = FILE_KEY_UNKNOWN;
    key->has_parent_component = false;
    return;
  }
  key->length = identity.length;
  key->has_parent_component = identity.has_parent_component;
}

/* One bounded demand-driven store for retained FILE occurrences. A view
 * borrows either this evaluation's compact arena or the supplied scratch.
 * Non-graph operand projections have their own lifetime and never enter it. */
enum { DOCUMENT_KEY_BYTES = 8192, DOCUMENT_KEY_PARENT = 1u << 15 };
typedef struct {
  uint16_t offset, length_tag;
} document_key_slot_t;

typedef struct {
  document_key_slot_t slots[SHELL_DEP_MAX_NODES];
  uint16_t used;
  char bytes[DOCUMENT_KEY_BYTES];
} document_key_arena_t;

typedef struct {
  document_key_arena_t *arena;
  const uint8_t *setup_owners; /* Optional reached-open census. */
  bool attempted;
} document_key_context_t;

typedef struct {
  const char *path;
  size_t length;
  bool parent;
} document_key_view_t;

_Static_assert(SG_EFFECT_MAX_PATH < DOCUMENT_KEY_PARENT - 1u &&
                   DOCUMENT_KEY_BYTES < UINT16_MAX,
               "retained lexical file cache widths");

static SHELL_NONNULL(1, 3, 4) document_key_view_t
    retained_document_key(const shell_dep_graph_t *graph, uint32_t document,
                          document_key_context_t *ctx,
                          effect_file_key_t *scratch) {
  if (!ctx->attempted) {
    ctx->attempted = true;
    ctx->arena = calloc(1, sizeof(*ctx->arena));
  }
  document_key_arena_t *arena = ctx->arena;
  document_key_slot_t *slot = arena ? &arena->slots[document] : NULL;
  if (slot && slot->length_tag) {
    if (slot->length_tag == UINT16_MAX)
      return (document_key_view_t){scratch->bytes, FILE_KEY_UNKNOWN, false};
    return (document_key_view_t){arena->bytes + slot->offset,
                                 slot->length_tag & ~DOCUMENT_KEY_PARENT,
                                 (slot->length_tag & DOCUMENT_KEY_PARENT) != 0};
  }
  scratch->length = FILE_KEY_UNREAD;
  resolve_file_key(graph, &graph->nodes[document].doc, scratch);
  if (slot) {
    if (scratch->length == FILE_KEY_UNKNOWN) {
      slot->length_tag = UINT16_MAX;
    } else if (scratch->length <= (size_t)DOCUMENT_KEY_BYTES - arena->used) {
      memcpy(arena->bytes + arena->used, scratch->bytes, scratch->length);
      *slot = (document_key_slot_t){
          arena->used,
          (uint16_t)(scratch->length |
                     (scratch->has_parent_component ? DOCUMENT_KEY_PARENT
                                                    : 0))};
      arena->used += (uint16_t)scratch->length;
    }
  }
  return (document_key_view_t){scratch->bytes, scratch->length,
                               scratch->has_parent_component};
}

/* Both operands are canonical paths with the same anchoring, without
 * parent components. The absolute slash root has no next separator to
 * check. The filesystem is not consulted. */
static SHELL_NONNULL(1, 3) bool path_in_lexical_tree(const char *path,
                                                     size_t length,
                                                     const char *root,
                                                     size_t root_length) {
  return length >= root_length && !memcmp(path, root, root_length) &&
         (length == root_length || (root_length == 1 && root[0] == '/') ||
          path[root_length] == '/');
}

/* Root frames were validated and copied at policy installation. */
static SHELL_NONNULL(1, 3) size_t read_framed_path_roots(
    const char *text, size_t length,
    sg_effect_operand_bytes_t roots[EFFECT_PATH_ROOT_LIMIT]) {
  shell_netstring_iter_t iter;
  shell_netstring_iter_init(&iter, (const unsigned char *)text, length);
  shell_netstring_view_t field;
  size_t count = 0;
  while (shell_netstring_iter_next(&iter, &field) == SHELL_NETSTRING_OK)
    roots[count++] = (sg_effect_operand_bytes_t){(const char *)field.payload,
                                                 field.payload_length};
  return count;
}

/* The caller proved lexical containment. Count normalized components
 * after the root, never the number of on-disk directories. */
static SHELL_NONNULL(1) bool relative_target_depth_allowed(const char *path,
                                                           size_t length,
                                                           size_t root_length,
                                                           unsigned maximum) {
  if (!maximum || length == root_length)
    return true;
  size_t depth = 1;
  for (size_t i = root_length + (root_length != 1u); i < length; ++i)
    if (path[i] == '/' && ++depth > maximum)
      return false;
  return true;
}

static SHELL_NONNULL(1, 3) bool path_in_root_union(
    const char *path, size_t length, const sg_effect_operand_bytes_t *roots,
    size_t count, bool strict, unsigned maximum_depth) {
  for (size_t i = 0; i < count; ++i)
    if ((!strict || length > roots[i].length) &&
        path_in_lexical_tree(path, length, roots[i].data, roots[i].length) &&
        relative_target_depth_allowed(path, length, roots[i].length,
                                      maximum_depth))
      return true;
  return false;
}

/* Both the candidate path and the authored roots are canonical absolutes. */
static SHELL_NONNULL(1, 3) bool path_in_framed_trees(const char *path,
                                                     size_t length,
                                                     const char *roots,
                                                     size_t roots_length,
                                                     bool strict) {
  sg_effect_operand_bytes_t decoded[EFFECT_PATH_ROOT_LIMIT];
  size_t count = read_framed_path_roots(roots, roots_length, decoded);
  return path_in_root_union(path, length, decoded, count, strict, 0);
}

/* Both tree bounds are lexical. A parent component is not safe to
 * collapse without filesystem identity evidence. */
static SHELL_NONNULL(1, 4) fact_truth_t
    file_tree_membership(const char *path, size_t length, bool parent,
                         const char *root, size_t root_length, bool strict) {
  if (length == FILE_KEY_UNKNOWN || parent)
    return FACT_UNKNOWN;
  return (!strict || length > root_length) &&
                 path_in_lexical_tree(path, length, root, root_length)
             ? FACT_YES
             : FACT_NO;
}

static SHELL_NONNULL(1, 4) fact_truth_t
    test_file_identity(const char *path, size_t length, bool parent,
                       const sg_effect_clause_t *c) {
  if (length == FILE_KEY_UNKNOWN)
    return FACT_UNKNOWN;
  sg_effect_path_match_t mode = scope_path_match(c);
  if (lexical_tree_union_mode(mode)) {
    if (parent)
      return FACT_UNKNOWN;
    bool inside =
        path_in_framed_trees(path, length, c->path, c->path_length, false);
    return inside != (mode == SG_EFFECT_PATH_OUTSIDE_TREES) ? FACT_YES
                                                            : FACT_NO;
  }
  if (mode != SG_EFFECT_PATH_EXACT) {
    fact_truth_t inside = file_tree_membership(path, length, parent, c->path,
                                               c->path_length, false);
    if (inside == FACT_UNKNOWN || mode == SG_EFFECT_PATH_IN_TREE)
      return inside;
    return inside == FACT_YES ? FACT_NO : FACT_YES;
  }
  return length == c->path_length && !memcmp(path, c->path, length) ? FACT_YES
                                                                    : FACT_NO;
}

static SHELL_NONNULL(1, 2, 4) fact_truth_t
    test_setup_relative_scope(const shell_dep_graph_t *graph,
                              const shell_dep_doc_t *doc,
                              document_key_view_t file,
                              const sg_effect_clause_t *selector);

/* A captured open can denote one of two lexical requests. Reuse the
 * ordinary identity projection for each, without putting either candidate
 * into the single-identity cache used by file-equality joins. At an original
 * open's relative scope, its selector root follows the same directory lane. */
static SHELL_NONNULL(1, 2, 3) fact_truth_t
    test_file_cwd_cover(const shell_dep_graph_t *graph,
                        const shell_dep_doc_t *doc,
                        const sg_effect_clause_t *clause, bool at_open_cwd) {
  shell_dep_doc_t projected = *doc;
  projected.cwd_known = projected.cwd_absolute = true;
  projected.cwd_alternate = 0;
  effect_file_key_t key;
  fact_truth_t first = FACT_UNKNOWN;
  for (unsigned lane = 0; lane < 2; lane++) {
    key.length = FILE_KEY_UNREAD;
    resolve_file_key(graph, &projected, &key);
    fact_truth_t grade =
        at_open_cwd ? test_setup_relative_scope(
                          graph, &projected,
                          (document_key_view_t){key.bytes, key.length,
                                                key.has_parent_component},
                          clause)
                    : test_file_identity(key.bytes, key.length,
                                         key.has_parent_component, clause);
    if (lane)
      return first == grade ? grade : FACT_UNKNOWN;
    if (grade == FACT_UNKNOWN)
      return FACT_UNKNOWN;
    first = grade;
    projected.cwd_offset = doc->cwd_alternate - 1u;
  }
  return FACT_UNKNOWN;
}

/* key is optional; when present it is initialized for this same document. */
static fact_truth_t cached_path_test(const shell_dep_graph_t *g,
                                     const shell_dep_doc_t *doc,
                                     const sg_effect_clause_t *c,
                                     effect_file_key_t *key) {
  if (!c->path)
    return FACT_YES;
  effect_file_key_t local;
  if (!key) {
    local.length = FILE_KEY_UNREAD;
    key = &local;
  }
  resolve_file_key(g, doc, key);
  if (key->length == FILE_KEY_UNKNOWN && doc && doc->cwd_alternate)
    return test_file_cwd_cover(g, doc, c, false);
  return test_file_identity(key->bytes, key->length, key->has_parent_component,
                            c);
}

static fact_truth_t path_test(const shell_dep_graph_t *g,
                              const shell_dep_doc_t *doc,
                              const sg_effect_clause_t *c) {
  return cached_path_test(g, doc, c, NULL);
}

static SHELL_NONNULL(1, 2, 4) fact_truth_t
    retained_path_test(const shell_dep_graph_t *graph,
                       const sg_effect_clause_t *clause, uint32_t document,
                       document_key_context_t *keys) {
  if (!clause->path)
    return FACT_YES;
  const shell_dep_doc_t *doc = &graph->nodes[document].doc;
  effect_file_key_t scratch;
  document_key_view_t view =
      retained_document_key(graph, document, keys, &scratch);
  if (view.length == FILE_KEY_UNKNOWN && doc->cwd_alternate)
    return test_file_cwd_cover(graph, doc, clause, false);
  return test_file_identity(view.path, view.length, view.parent, clause);
}

static fact_truth_t join_test(const shell_dep_graph_t *g, uint32_t join,
                              const effect_fact_t *a, const effect_fact_t *b,
                              effect_file_key_t *ka, effect_file_key_t *kb) {
  if (((join & SG_EFFECT_JOIN_OWNER) && a->owner != b->owner) ||
      ((join & SG_EFFECT_JOIN_PEER_TO_OWNER) && a->peer != b->owner))
    return FACT_NO;
  if (!(join & SG_EFFECT_JOIN_FILE))
    return FACT_YES;
  resolve_file_key(g, a->document, ka);
  if (ka->length == FILE_KEY_UNKNOWN)
    return FACT_UNKNOWN;
  resolve_file_key(g, b->document, kb);
  if (kb->length == FILE_KEY_UNKNOWN)
    return FACT_UNKNOWN;
  return ka->length == kb->length &&
                 memcmp(ka->bytes, kb->bytes, ka->length) == 0
             ? FACT_YES
             : FACT_NO;
}

/* For a bare retained graph, use Shellsplit's static-word contract. Never
 * substitute literal spelling for dynamic argv or expand tilde locally. */
typedef struct {
  char *data;
  size_t length, capacity;
  bool incomplete;
} effect_word_t;

static bool write_word_byte(unsigned char byte, size_t offset, void *context) {
  (void)offset;
  effect_word_t *word = context;
  if (word->length == word->capacity || byte == 0) {
    word->incomplete = true;
    return false;
  }
  word->data[word->length++] = (char)byte;
  return true;
}

/* Return only established single argv words, not dynamic expressions or
 * erased source words. Apply the same context guard as command policies. */
static SHELL_NONNULL(1, 3,
                     5) bool decode_arg(const shell_dep_cmd_t *cmd, uint32_t i,
                                        char *out, size_t cap, size_t *len,
                                        const shell_dep_word_value_t *value) {
  if (value && value->resolved) {
    if (value->count != 1 || value->first_length > cap ||
        memchr(value->first, 0, value->first_length))
      return false;
    *len = value->first_length;
    memcpy(out, value->first, *len);
    return true;
  }
  if (value && (value->dynamic || value->abstract_kind))
    return false;
  const char *token = cmd->tokens[i];
  size_t n = cmd->token_lens[i];
  if (n > 8192)
    return false;
  effect_word_t word = {.data = out, .capacity = cap};
  return shell_word_visit_static_argument(token, n, write_word_byte, &word,
                                          len) &&
         !word.incomplete && *len == word.length;
}

enum { EFFECT_ARGV_CAPACITY = 8192 };

typedef struct {
  size_t used, fields;
} effect_argv_cursor_t;

/* A resolved word contributes its validated frames, including zero frames
 * for an erased word. A decoded static word contributes exactly one frame. */
static SHELL_NONNULL(1, 2) bool append_effect_word(
    unsigned char *argv, effect_argv_cursor_t *cursor,
    const shell_dep_word_value_t *value, const char *literal, size_t length) {
  size_t capacity = EFFECT_ARGV_CAPACITY - cursor->used;
  if (value && value->resolved) {
    if (value->length > capacity)
      return false;
    if (value->length)
      memcpy(argv + cursor->used, value->netargv, value->length);
    cursor->used += value->length;
    cursor->fields += value->count;
    return true;
  }
  size_t encoded;
  if (shell_netstring_write(argv + cursor->used, capacity, literal, length,
                            &encoded) != SHELL_NETSTRING_OK)
    return false;
  cursor->used += encoded;
  ++cursor->fields;
  return true;
}

/* Append the remaining lexical tokens after any already-certified prefix.
 * The effect model can reuse the head it decoded for scope selection. */
static SHELL_NONNULL(1, 4, 5) bool append_effect_argv(
    const shell_dep_node_t *node, const shell_command_arguments_t *arguments,
    uint32_t first, unsigned char *argv, effect_argv_cursor_t *cursor) {
  char word[EFFECT_ARGV_CAPACITY];
  for (uint32_t i = first; i < node->cmd.token_count; ++i) {
    const shell_dep_word_value_t *value =
        shell_command_argument_value(node, arguments, i);
    size_t decoded = 0;
    if (!(value && value->resolved) &&
        !decode_arg(&node->cmd, i, word, sizeof(word), &decoded, value))
      return false;
    if (!append_effect_word(argv, cursor, value, word, decoded))
      return false;
  }
  return cursor->fields != 0;
}

static SHELL_NONNULL(1, 2, 4) fact_truth_t
    match_effect_argv(const st_policy_t *policy, const unsigned char *argv,
                      size_t used, sg_error_t *error) {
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

static fact_truth_t command_test(const shell_dep_node_t *node,
                                 const st_policy_t *policy, sg_error_t *error,
                                 const shell_command_arguments_t *arguments) {
  if (!policy)
    return FACT_YES;
  if (node->type != SHELL_NODE_CMD || node->cmd.kind != SHELL_COMMAND_SIMPLE ||
      !node->cmd.token_count)
    return FACT_UNKNOWN;
  unsigned char argv[EFFECT_ARGV_CAPACITY];
  effect_argv_cursor_t cursor = {0};
  if (!append_effect_argv(node, arguments, 0, argv, &cursor))
    return FACT_UNKNOWN;
  return match_effect_argv(policy, argv, cursor.used, error);
}

enum { EFFECT_SUBJECT_UNTESTED = 3 };

typedef enum {
  ORIGIN_OPERAND_UNTESTED,
  ORIGIN_OPERAND_OUTSIDE,
  ORIGIN_OPERAND_CANDIDATE,
} origin_operand_status_t;

typedef struct {
  uint16_t field;
  uint8_t status, shape, token;
} origin_operand_t;

/* One bounded source-word cache per evaluation. Key both owner and token:
 * a shape can project more than one word, and names are not part of the key.
 * Consecutive tokens of an owner use distinct slots. */
enum { ORIGIN_WORD_SLOTS = SHELL_DEP_MAX_NODES };

typedef struct {
  shell_word_reference_set_t set;
  uint64_t inherited;
  uint8_t owner, token, status, checked, literal;
} origin_word_entry_t;

enum {
  ORIGIN_REFERENCES = 1u,
  ORIGIN_LITERAL = 2u,
  ORIGIN_JOURNAL_CHECKED = 4u,
  ORIGIN_JOURNAL_PRESENT = 8u,
  ORIGIN_BARE_REFERENCE = 16u,
  ORIGIN_COMPUTED_CHECKED = 32u,
  ORIGIN_COMPUTED = 64u,
};

typedef struct {
  const sg_effect_operand_model_t *model;
  origin_operand_t selected[SHELL_DEP_MAX_NODES];
  uint64_t contributing_words[SHELL_DEP_MAX_NODES];
  origin_word_entry_t words[ORIGIN_WORD_SLOTS];
} source_reference_memo_t;

_Static_assert(SHELL_DEP_MAX_TOKENS <= 64u,
               "a source suffix fits a packed token set");
_Static_assert(EFFECT_ARGV_CAPACITY <= UINT16_MAX,
               "each certified argv field index fits the origin selection");
_Static_assert(ORIGIN_WORD_SLOTS >= SHELL_DEP_MAX_TOKENS &&
                   (ORIGIN_WORD_SLOTS & (ORIGIN_WORD_SLOTS - 1u)) == 0,
               "the odd token stride permutes power-of-two cache slots");
_Static_assert(SHELL_DEP_MAX_NODES <= UINT8_MAX + 1u,
               "reference cache owner keys fit in one byte");
_Static_assert(EFFECT_ARGV_CAPACITY <= UINT16_MAX,
               "reference offsets cover the accepted argv words");
_Static_assert(SHELL_DEP_MAX_TOKENS <= UINT8_MAX,
               "reference cache keys fit in one byte");

typedef struct {
  shell_flow_scalar_origin_index_t index;
  shell_flow_scalar_origin_event_t *events;
  shell_flow_scalar_origin_view_t command_view;
} scalar_origin_context_t;

typedef struct {
  const shell_dep_graph_t *graph;
  const shell_command_arguments_t *arguments;
  source_reference_memo_t *source_references;
  scalar_origin_context_t *scalar_origins;
  document_key_context_t *document_keys;
  const st_policy_t *policy[2];
  uint8_t truth[2][SHELL_DEP_MAX_NODES];
  uint8_t replace;
} command_subject_index_t;

/* A policy membership result depends on the borrowed policy, unchanged
 * graph owner and argument view. Both node and nonnull policy are borrowed.
 * The returned slot is valid until another policy requests a slot. */
static SHELL_NONNULL(1, 2, 3) uint8_t *command_membership_slot(
    command_subject_index_t *index, const shell_dep_node_t *node,
    const st_policy_t *policy) {
  unsigned slot;
  if (index->policy[0] == policy)
    slot = 0;
  else if (index->policy[1] == policy)
    slot = 1;
  else {
    slot = index->replace;
    index->replace ^= 1u;
    index->policy[slot] = policy;
    memset(index->truth[slot], EFFECT_SUBJECT_UNTESTED,
           index->graph->node_count);
  }
  return &index->truth[slot][node - index->graph->nodes];
}

static SHELL_NONNULL(1, 2, 4) fact_truth_t
    memoized_command_test(command_subject_index_t *index,
                          const shell_dep_node_t *node,
                          const st_policy_t *policy, sg_error_t *error) {
  if (!policy)
    return FACT_YES;
  uint8_t *saved = command_membership_slot(index, node, policy);
  if (*saved != EFFECT_SUBJECT_UNTESTED)
    return (fact_truth_t)*saved;
  fact_truth_t truth = command_test(node, policy, error, index->arguments);
  if (*error == SG_OK)
    *saved = (uint8_t)truth;
  return truth;
}

/* Full-argv tests can use the same membership cache whether framing was
 * needed for the test itself or for an operand projection. A suffix is not
 * a full invocation and must never populate that cache. */
static SHELL_NONNULL(1, 2, 3, 5, 6) fact_truth_t
    framed_command_test(const shell_dep_node_t *node, const st_policy_t *policy,
                        const unsigned char *argv, size_t length,
                        command_subject_index_t *subjects, sg_error_t *error) {
  uint8_t *saved = command_membership_slot(subjects, node, policy);
  if (*saved != EFFECT_SUBJECT_UNTESTED)
    return (fact_truth_t)*saved;
  fact_truth_t result = match_effect_argv(policy, argv, length, error);
  if (*error == SG_OK)
    *saved = (uint8_t)result;
  return result;
}

static bool same_operand_word(const void *p, size_t n,
                              sg_effect_operand_bytes_t word) {
  return word.length && word.length == n && !memcmp(p, word.data, n);
}

static bool operand_prefix(const char *p, size_t n,
                           sg_effect_operand_bytes_t prefix) {
  return prefix.length && prefix.length <= n &&
         !memcmp(p, prefix.data, prefix.length);
}

/* Both complete argv and per-token expansion records use the same
 * netstring framing and operand byte contract. The extracted view borrows
 * the caller's framing buffer. */
static SHELL_NONNULL(1, 4) bool framed_operand_view(
    const char *frames, size_t frame_length, size_t index,
    shell_netstring_view_t *field, shell_netstring_view_t *predecessor) {
  shell_netstring_iter_t iter;
  shell_netstring_iter_init(&iter, frames, frame_length);
  for (size_t j = 0; j <= index; ++j) {
    if (shell_netstring_iter_next(&iter, field) != SHELL_NETSTRING_OK)
      return false;
    if (predecessor && j + 1u == index)
      *predecessor = *field;
  }
  return true;
}

static SHELL_NONNULL(1, 4, 6) bool copy_framed_operand(
    const char *frames, size_t frame_length, size_t index, char *word,
    size_t capacity, size_t *length, shell_netstring_view_t *predecessor) {
  shell_netstring_view_t field;
  if (!framed_operand_view(frames, frame_length, index, &field, predecessor) ||
      field.payload_length > capacity ||
      memchr(field.payload, 0, field.payload_length))
    return false;
  memcpy(word, field.payload, field.payload_length);
  *length = field.payload_length;
  return true;
}

/* Zero means no selectable operand, including a request for argv[0]. */
static inline size_t logical_operand_slot(size_t fields, size_t position,
                                          bool from_end) {
  if (position >= fields)
    return 0;
  return from_end ? fields - 1u - position : position;
}

static inline SHELL_NONNULL(1) size_t
    operand_slot_for_width(const sg_effect_operand_model_t *model,
                           size_t fields) {
  return logical_operand_slot(fields, model->argument, model->from_end);
}

/* Read one field of a certified source word without serializing the
 * invocation again. Static and single-field resolved words use decode_arg. */
static SHELL_NONNULL(1, 4, 6) bool copy_certified_field(
    const shell_dep_cmd_t *cmd, uint32_t token,
    const shell_dep_word_value_t *value, char *word, size_t capacity,
    size_t *length, size_t index, shell_netstring_view_t *previous) {
  if (shell_command_certified_field_count(value) > 1u)
    return copy_framed_operand(value->netargv, value->length, index, word,
                               capacity, length, previous);
  return decode_arg(cmd, token, word, capacity, length, value);
}

/* A positive membership memo is evidence that this same invocation's
 * full exact argv already fit the framing bound. Resolved words supply
 * their field counts; a static word contributed exactly one field. */
static SHELL_NONNULL(1, 2, 4, 6) void select_certified_operand(
    const shell_dep_node_t *node, const sg_effect_operand_model_t *model,
    const shell_command_arguments_t *arguments, char *word, size_t capacity,
    operand_selection_t *selection, sg_effect_operand_bytes_t marker,
    bool source_only, size_t argv_width) {
  const shell_dep_cmd_t *cmd = &node->cmd;
  size_t wanted = model->argument;
  if (model->from_end) {
    if (!argv_width)
      for (uint32_t i = 0; i < cmd->token_count; ++i) {
        const shell_dep_word_value_t *value =
            shell_command_argument_value(node, arguments, i);
        argv_width += shell_command_certified_field_count(value);
      }
    wanted = operand_slot_for_width(model, argv_width);
  }
  if (!wanted)
    return;                       /* argv[0] is not an operand. */
  size_t remaining = wanted - 1u; /* Direct command head contributed one. */
  uint32_t prior_token = 0;
  size_t prior_width = 0;
  const shell_dep_word_value_t *prior_value = NULL;
  for (uint32_t i = 1; i < cmd->token_count; ++i) {
    const shell_dep_word_value_t *value =
        shell_command_argument_value(node, arguments, i);
    size_t fields = shell_command_certified_field_count(value);
    if (remaining >= fields) {
      remaining -= fields;
      if (marker.length && fields) {
        prior_token = i;
        prior_value = value;
        prior_width = fields;
      }
      continue;
    }
    if (source_only) {
      selection->source_token = i;
      selection->source_field = (uint16_t)remaining;
      return;
    }
    shell_netstring_view_t previous = {0};
    bool same_word = marker.length && remaining;
    if (!copy_certified_field(cmd, i, value, word, capacity, &selection->length,
                              remaining, same_word ? &previous : NULL))
      return;
    selection->slot = (uint32_t)wanted;
    if (same_word) {
      selection->after_marker =
          same_operand_word(previous.payload, previous.payload_length, marker);
    } else if (prior_width) {
      char adjacent[SG_EFFECT_MAX_OPERAND_TEXT];
      size_t length;
      selection->after_marker =
          copy_certified_field(cmd, prior_token, prior_value, adjacent,
                               sizeof adjacent, &length, prior_width - 1u,
                               NULL) &&
          same_operand_word(adjacent, length, marker);
    }
    return;
  }
}

static SHELL_NONNULL(1) bool direct_operand_owner(const shell_dep_cmd_t *cmd) {
  return cmd->effective_command_known && !cmd->effective_command_token &&
         cmd->effective_command_wrapper == SHELL_DEP_COMMAND_DIRECT;
}

/* Exact command scope is shared by file operands, destinations and
 * placement queries. Return the decoded head for callers framing argv. */
static SHELL_NONNULL(1, 2, 4, 6, 7) fact_truth_t
    modeled_operand_scope(const shell_dep_node_t *node,
                          const sg_effect_operand_model_t *model,
                          const shell_command_arguments_t *arguments,
                          char *word, size_t capacity, size_t *length,
                          const shell_dep_word_value_t **head_value) {
  const shell_dep_cmd_t *cmd = &node->cmd;
  uint32_t head =
      cmd->effective_command_known ? cmd->effective_command_token : 0;
  *head_value = shell_command_argument_value(node, arguments, head);
  if (!decode_arg(cmd, head, word, capacity, length, *head_value) ||
      !cmd->effective_command_known)
    return FACT_UNKNOWN;
  if (!same_operand_word(word, *length, model->command))
    return FACT_NO;
  return direct_operand_owner(cmd) ? FACT_YES : FACT_UNKNOWN;
}

/* Scope limits uncertainty to the policy's command. Only the borrowed
 * command policy knows the admitted invocation shape. No options, tool
 * names, or operand conventions are encoded here. */
static bool
read_modeled_operand(const shell_dep_node_t *node,
                     const sg_effect_operand_model_t *model, char *word,
                     size_t capacity, operand_selection_t *selection,
                     sg_effect_operand_bytes_t marker, sg_error_t *error,
                     command_subject_index_t *subjects, bool source_only) {
  *selection = (operand_selection_t){.length = SIZE_MAX};
  size_t len;
  const shell_dep_word_value_t *head_value;
  fact_truth_t scope = modeled_operand_scope(node, model, subjects->arguments,
                                             word, capacity, &len, &head_value);
  if (scope != FACT_YES)
    return scope != FACT_NO;

  uint8_t *saved = command_membership_slot(subjects, node, model->shape_policy);
  if (*saved == FACT_NO) {
    selection->shape = SHAPE_EXCLUDED;
    return true;
  }
  if (*saved == FACT_YES) {
    selection->shape = SHAPE_MATCHED;
    select_certified_operand(node, model, subjects->arguments, word, capacity,
                             selection, marker, source_only, 0);
    return true;
  }

  unsigned char argv[EFFECT_ARGV_CAPACITY];
  effect_argv_cursor_t cursor = {0};
  if (!append_effect_word(argv, &cursor, head_value, word, len) ||
      !append_effect_argv(node, subjects->arguments, 1, argv, &cursor))
    return true;
  fact_truth_t shape = framed_command_test(node, model->shape_policy, argv,
                                           cursor.used, subjects, error);
  if (shape == FACT_NO)
    selection->shape = SHAPE_EXCLUDED;
  else if (shape == FACT_YES)
    selection->shape = SHAPE_MATCHED;
  if (shape != FACT_YES)
    return true;
  if (source_only) {
    select_certified_operand(node, model, subjects->arguments, word, capacity,
                             selection, marker, true, cursor.fields);
    return true;
  }
  size_t index = operand_slot_for_width(model, cursor.fields);
  if (!index)
    return true;
  shell_netstring_view_t previous;
  bool adjacent = marker.length && index > 1u;
  if (!copy_framed_operand((const char *)argv, cursor.used, index, word,
                           capacity, &selection->length,
                           adjacent ? &previous : NULL))
    return true;
  selection->slot = (uint32_t)index;
  selection->after_marker =
      adjacent &&
      same_operand_word(previous.payload, previous.payload_length, marker);
  return true;
}

/* A transient resolved FILE document, never inserted into the graph.
 * The decoded bytes are borrowed and their interpretation uses the same
 * occurrence CWD as a shell-owned file document. */
static SHELL_NONNULL(1) shell_dep_doc_t
    operand_file_document_at(const char *value, uint32_t length,
                             uint32_t cwd_offset, bool cwd_known,
                             bool cwd_absolute) {
  return (shell_dep_doc_t){.kind = SHELL_DOC_FILE,
                           .path = value,
                           .path_len = length,
                           .cwd_offset = cwd_offset,
                           .cwd_known = cwd_known,
                           .cwd_absolute = cwd_absolute,
                           .value = value,
                           .value_len = length,
                           .flags = SHELL_DEP_DOC_FLAG_RESOLVED_PATH};
}

static SHELL_NONNULL(1, 2) shell_dep_doc_t
    operand_file_document(const shell_dep_cmd_t *cmd, const char *value,
                          uint32_t length) {
  return operand_file_document_at(value, length, cmd->cwd_offset,
                                  cmd->cwd_known, cmd->cwd_absolute);
}

static SHELL_NONNULL(1, 2, 3, 4, 5, 6) bool read_marked_operand(
    const shell_dep_node_t *node, const sg_effect_operand_model_t *model,
    operand_storage_t *storage, command_subject_index_t *subjects,
    operand_selection_t *selection, sg_error_t *error, bool source_only);

static bool project_operand(const shell_dep_graph_t *g, uint32_t i,
                            const sg_effect_operand_model_t *model,
                            bool require_proof, effect_fact_t *out,
                            operand_storage_t *storage, sg_error_t *error,
                            command_subject_index_t *subjects) {
  const shell_dep_node_t *node = &g->nodes[i];
  if (node->type != SHELL_NODE_CMD || node->cmd.kind != SHELL_COMMAND_SIMPLE ||
      !node->cmd.token_count)
    return false;
  operand_selection_t selection;
  *out = (effect_fact_t){.owner = i, .certainty = FACT_UNKNOWN};
  bool candidate = model->data_window_marker.length
                       ? read_marked_operand(node, model, storage, subjects,
                                             &selection, error, false)
                       : read_modeled_operand(node, model, storage->data,
                                              sizeof(storage->data), &selection,
                                              (sg_effect_operand_bytes_t){0},
                                              error, subjects, false);
  if (!candidate)
    return false;
  out->shape = selection.shape;
  out->operand_slot = selection.slot;
  size_t len = selection.length;
  if (len == SIZE_MAX)
    return true;
  const shell_dep_cmd_t *cmd = &node->cmd;
  const char *word = storage->data;
  if (same_operand_word(word, len, model->no_file))
    return false;
  if (operand_prefix(word, len, model->unresolved_prefix))
    return true;
  size_t skip = model->file_prefix.length;
  if (skip && !operand_prefix(word, len, model->file_prefix))
    return require_proof;
  if (len == skip)
    return true;

  const char *value = word + skip;
  uint32_t length = (uint32_t)(len - skip);
  storage->file = operand_file_document(cmd, value, length);
  out->document = &storage->file;
  out->certainty = FACT_YES;
  return true;
}

/* Both literal and anchored requests use the same decoder. The caller
 * supplies a proved absolute CWD when admitting a relative field. */
static SHELL_NONNULL(1, 4) bool lexical_operand_key_at(
    const shell_dep_graph_t *graph, sg_effect_operand_bytes_t field,
    uint32_t cwd, effect_file_key_t *key) {
  if (!field.length || field.length > SG_EFFECT_MAX_PATH ||
      memchr(field.data, 0, field.length))
    return false;
  shell_dep_doc_t doc = operand_file_document_at(
      field.data, (uint32_t)field.length, cwd, true, true);
  key->length = FILE_KEY_UNREAD;
  resolve_file_key(graph, &doc, key);
  return key->length != FILE_KEY_UNKNOWN && !key->has_parent_component;
}

static SHELL_NONNULL(1, 3) bool absolute_lexical_operand_key(
    const shell_dep_graph_t *graph, sg_effect_operand_bytes_t field,
    effect_file_key_t *key) {
  return field.length && field.data[0] == '/' &&
         lexical_operand_key_at(graph, field, 0, key);
}

/* ENV_PREFIX certifies a scalar identifier. Its only nonliteral bytes
 * are escaped physical newlines; comparison need not scan the RHS. */
static SHELL_NONNULL(1, 2) bool prefix_name_matches(const shell_dep_doc_t *doc,
                                                    const char *name,
                                                    size_t n) {
  if (doc->name_len <= n)
    return doc->name_len == n && !memcmp(doc->name, name, n);
  size_t i = 0, j = 0;
  while (i < doc->name_len) {
    char byte = doc->name[i++];
    if (byte == '\\' && i < doc->name_len && doc->name[i] == '\n') {
      ++i;
      continue;
    }
    if (j == n || name[j++] != byte)
      return false;
  }
  return j == n;
}

/* An inherited route already names its exact boundary resource. Do not
 * use source_fd (the local stdout/stderr lane) to classify that resource. */
static fact_truth_t match_inherited_output_destination(uint32_t number,
                                                       uint16_t mask) {
  return !mask || (number < 10u && (mask & (1u << number))) ? FACT_YES
                                                            : FACT_NO;
}

static bool project_clause(const shell_dep_graph_t *g, uint32_t i,
                           const sg_effect_clause_t *clause, effect_fact_t *out,
                           operand_storage_t *storage, sg_error_t *error,
                           command_subject_index_t *subjects) {
  if (clause->kind == SG_EFFECT_COMMAND_ENV_PREFIX) {
    const shell_dep_edge_t *e = &g->edges[i];
    if (e->type != SHELL_EDGE_ENV || e->flags != SHELL_DEP_EDGE_FLAG_ENV_PREFIX)
      return false;
    const shell_dep_doc_t *doc = &g->nodes[e->from].doc;
    if (!prefix_name_matches(doc, clause->environment_name,
                             clause->environment_name_length))
      return false;
    *out =
        (effect_fact_t){.owner = e->to, .document = doc, .certainty = FACT_YES};
    return true;
  }
  if (file_operand_kind(clause->kind) && !file_requirement_kind(clause->kind))
    return project_operand(g, i, clause->operand_model,
                           clause->kind == SG_EFFECT_COMMAND_FILE_OPERAND, out,
                           storage, error, subjects);
  if (!node_kind(clause->kind))
    return (!clause->inherited_output_destinations ||
            (g->nodes[g->edges[i].to].type == SHELL_NODE_FD &&
             match_inherited_output_destination(
                 g->nodes[g->edges[i].to].fd.number,
                 clause->inherited_output_destinations) == FACT_YES)) &&
           project(g, i, clause->kind, out);
  const shell_dep_node_t *node = &g->nodes[i];
  if (node->type != SHELL_NODE_CMD ||
      (clause->kind != SG_EFFECT_ASYNC_COMMAND &&
       (node->cmd.kind != SHELL_COMMAND_SIMPLE || !node->cmd.token_count)))
    return false;
  *out = (effect_fact_t){.owner = i, .certainty = FACT_YES};
  return true;
}

static SHELL_NONNULL(1, 2,
                     3) bool launch_cwd_tree(const shell_dep_graph_t *graph,
                                             const shell_dep_cmd_t *cmd,
                                             sg_effect_clause_t *tree);

typedef struct {
  uint8_t lower, upper;
} launch_file_slot_span_t;

/* Selection is independent of the lexical predicate. An unresolved
 * binding or mode can be selected, but never proves a selected capability. */
static SHELL_NONNULL(1, 3) fact_truth_t
    select_auxiliary_file(const shell_dep_graph_t *graph, uint16_t file,
                          const sg_effect_clause_t *selector, uint32_t slot) {
  uint32_t fd = slot + SHELL_DEP_LAUNCH_FD_FIRST;
  if (file == SHELL_DEP_LAUNCH_FILE_NONE ||
      (selector->auxiliary_descriptor && selector->auxiliary_descriptor != fd))
    return FACT_NO;
  if (file == SHELL_DEP_LAUNCH_FILE_UNKNOWN)
    return FACT_UNKNOWN;
  if (!selector->auxiliary_open_modes)
    return FACT_YES;
  uint8_t mode = graph->nodes[file - 1u].doc.path_open_mode;
  if (mode == SHELL_DEP_PATH_OPEN_NONE)
    return FACT_UNKNOWN;
  return selector->auxiliary_open_modes & (1u << mode) ? FACT_YES : FACT_NO;
}

/* A slot is one possible capability, even when multiple slots borrow the
 * same document. Resolve membership using the original open's identity. */
static SHELL_NONNULL(1, 2, 3) launch_file_slot_span_t
    launch_file_slot_span(const shell_dep_graph_t *graph,
                          const shell_dep_cmd_t *cmd,
                          const sg_effect_clause_t *selector,
                          document_key_context_t *keys) {
  launch_file_slot_span_t count = {0};
  sg_effect_clause_t lexical;
  const sg_effect_clause_t *scope = selector;
  if (!selector->path && selector->kind == SG_EFFECT_AUX_FD_FILES_IN_TREE) {
    if (launch_cwd_tree(graph, cmd, &lexical)) {
      lexical.kind = selector->kind;
      scope = &lexical;
    } else {
      scope = NULL;
    }
  }
  for (uint32_t slot = 0; slot < SHELL_DEP_LAUNCH_FD_COUNT; ++slot) {
    uint16_t file = cmd->launch_files[slot];
    fact_truth_t selected = select_auxiliary_file(graph, file, selector, slot);
    if (selected == FACT_NO)
      continue;
    fact_truth_t match = file != SHELL_DEP_LAUNCH_FILE_UNKNOWN && scope
                             ? retained_path_test(graph, scope, file - 1u, keys)
                             : FACT_UNKNOWN;
    if (selected < match)
      match = selected;
    count.lower += match == FACT_YES;
    count.upper += match != FACT_NO;
  }
  return count;
}

static SHELL_NONNULL(1, 2, 3, 4) launch_file_slot_span_t
    distinct_auxiliary_file_span(const shell_dep_graph_t *graph,
                                 const shell_dep_cmd_t *cmd,
                                 const sg_effect_clause_t *selector,
                                 document_key_context_t *keys);

static fact_truth_t launch_file_test(const shell_dep_graph_t *graph,
                                     const shell_dep_cmd_t *cmd,
                                     const sg_effect_clause_t *clause,
                                     document_key_context_t *keys) {
  launch_file_slot_span_t count =
      clause->kind == SG_EFFECT_AUX_FD_DISTINCT_FILE_COUNT
          ? distinct_auxiliary_file_span(graph, cmd, clause, keys)
          : launch_file_slot_span(graph, cmd, clause, keys);
  if (auxiliary_file_count_kind(clause->kind)) {
    if (count.lower > clause->maximum_auxiliary_files ||
        count.upper < clause->minimum_auxiliary_files)
      return FACT_NO;
    return count.lower >= clause->minimum_auxiliary_files &&
                   count.upper <= clause->maximum_auxiliary_files
               ? FACT_YES
               : FACT_UNKNOWN;
  }
  bool lacks = clause->kind == SG_EFFECT_AUX_FD_FILES_IN_TREE ||
               clause->kind == SG_EFFECT_AUX_FD_LACKS_FILE ||
               clause->kind == SG_EFFECT_AUX_FD_LACKS_FILE_IN_TREE;
  return count.lower   ? (lacks ? FACT_NO : FACT_YES)
         : count.upper ? FACT_UNKNOWN
                       : (lacks ? FACT_YES : FACT_NO);
}

/* Mixed route classes need not coexist. The modeled union only proves
 * compliance when every possible binding is accepted. */
static fact_truth_t launch_routes_allowed(uint8_t routes, uint8_t allowed,
                                          uint8_t unknown) {
  if (!routes || (routes & unknown))
    return FACT_UNKNOWN;
  if (!(routes & allowed))
    return FACT_NO;
  return routes & ~allowed ? FACT_UNKNOWN : FACT_YES;
}

/* Bind one original mode test to a captured launch-output descriptor.
 * Both workspace grammars use this same classification of open facts. */
static SHELL_NONNULL(1, 2) fact_truth_t
    output_open_mode_test(const shell_dep_cmd_t *cmd,
                          const sg_effect_clause_t *clause) {
  uint8_t allowed =
      clause->kind == SG_EFFECT_COMMAND_OUTPUT_FILE_MODE_IN_TREE ||
              clause->kind ==
                  SG_EFFECT_COMMAND_OUTPUT_FILE_MODE_IN_ENV_PATH_LIST
          ? (uint8_t)clause->required_output_file_modes
          : SHELL_DEP_LAUNCH_WRITE_APPEND;
  return launch_routes_allowed(
      cmd->launch_output_modes[clause->output_descriptor - 1u], allowed,
      SHELL_DEP_LAUNCH_WRITE_UNKNOWN);
}

static fact_truth_t launch_stdin_allowed(uint8_t routes, uint8_t allowed) {
  return launch_routes_allowed(routes, allowed, SHELL_DEP_LAUNCH_STDIN_UNKNOWN);
}

/* Use the same recorded fd-0 class/common-document evidence for
 * all lexical launch comparisons. Do not query or model inherited FDs. */
static SHELL_NONNULL(1) uint16_t
    common_launch_input_document(const shell_dep_cmd_t *cmd) {
  if (cmd->launch_stdin_file)
    return cmd->launch_stdin_file;
  return launch_stdin_allowed(cmd->launch_stdin_routes,
                              SHELL_DEP_LAUNCH_STDIN_FILE) == FACT_NO
             ? SHELL_DEP_LAUNCH_FILE_NONE
             : SHELL_DEP_LAUNCH_FILE_UNKNOWN;
}

/* A value-level FILE subset is not evidence that every route is a file.
 * Preserve all-route requirements and key joins, which need a complete
 * binding rather than the conditional file projection. */
static SHELL_NONNULL(1) uint16_t
    whole_launch_stdin_pair(const shell_dep_cmd_t *cmd) {
  return cmd->launch_stdin_routes == SHELL_DEP_LAUNCH_STDIN_FILE
             ? cmd->launch_stdin_alternatives
             : UINT16_MAX;
}

static SHELL_NONNULL(1) uint16_t
    whole_launch_output_pair(const shell_dep_cmd_t *cmd, unsigned lane) {
  return cmd->launch_output_modes[lane] & ~SHELL_DEP_LAUNCH_WRITE_FILE
             ? UINT16_MAX
             : cmd->launch_output_alternatives[lane];
}

/* Normalize a launch summary into a bounded document set. Zero excludes
 * file bindings; UINT16_MAX means no complete set is available. */
static uint16_t launch_binding_documents(uint16_t common, uint16_t pair) {
  if (common == SHELL_DEP_LAUNCH_FILE_NONE)
    return 0;
  return common ? common : pair ? pair : UINT16_MAX;
}

typedef struct {
  const shell_dep_cmd_t *command;
  const sg_effect_clause_t *selector; /* NULL for an unscoped pair. */
  uint32_t owner;
} launch_pair_scope_t;

static SHELL_NONNULL(1, 2, 3) fact_truth_t
    launch_path_selector_test(const shell_dep_graph_t *graph,
                              const shell_dep_cmd_t *cmd,
                              const sg_effect_clause_t *selector,
                              document_key_view_t view);

typedef struct {
  document_key_view_t file[2];
  uint32_t cwd[2];
  unsigned count;
} original_file_cover_t;

/* A single absolute lexical key is still cached per occurrence. Expand a
 * bounded original CWD cover only when that key was not sufficient. Neither
 * rendering is a filesystem identity. The two output keys are borrowed. */
static SHELL_NONNULL(1, 3, 4) original_file_cover_t
    original_file_cover(const shell_dep_graph_t *graph, uint32_t document,
                        document_key_context_t *keys,
                        effect_file_key_t scratch[2]) {
  const shell_dep_doc_t *doc = &graph->nodes[document].doc;
  original_file_cover_t cover = {.count = 1};
  cover.file[0] = retained_document_key(graph, document, keys, &scratch[0]);
  cover.cwd[0] = doc->cwd_offset;
  if (cover.file[0].length != FILE_KEY_UNKNOWN || !doc->cwd_alternate)
    return cover;
  cover.count = 2;
  cover.cwd[1] = doc->cwd_alternate - 1u;
  shell_dep_doc_t lane = *doc;
  lane.cwd_known = lane.cwd_absolute = true;
  lane.cwd_alternate = 0;
  for (unsigned j = 0; j < 2; j++) {
    lane.cwd_offset = cover.cwd[j];
    scratch[j].length = FILE_KEY_UNREAD;
    resolve_file_key(graph, &lane, &scratch[j]);
    cover.file[j] = (document_key_view_t){scratch[j].bytes, scratch[j].length,
                                          scratch[j].has_parent_component};
  }
  return cover;
}

/* Equal cover sets do not establish covariance. The reached setup
 * census must independently bind the original open to this invocation. */
static SHELL_NONNULL(1, 2, 3) bool original_cover_matches_launch(
    const original_file_cover_t *cover, const shell_dep_cmd_t *cmd,
    const uint8_t *setup_owners, uint32_t document, uint32_t owner) {
  return cover->count == 2 && cmd->cwd_alternate &&
         setup_owners[document] == owner + 1u &&
         ((cover->cwd[0] == cmd->cwd_offset &&
           cover->cwd[1] + 1u == cmd->cwd_alternate) ||
          (cover->cwd[0] + 1u == cmd->cwd_alternate &&
           cover->cwd[1] == cmd->cwd_offset));
}

static SHELL_NONNULL(1, 2, 3, 5) fact_truth_t
    retained_launch_path_scope(const shell_dep_graph_t *graph,
                               const shell_dep_cmd_t *cmd,
                               const sg_effect_clause_t *selector,
                               uint32_t document, document_key_context_t *keys);

static SHELL_NONNULL(1, 4) fact_truth_t
    lexical_launch_pair_distinct(const shell_dep_graph_t *graph, uint8_t input,
                                 uint8_t output, document_key_context_t *keys,
                                 const launch_pair_scope_t *scope) {
  /* Two aliases to one original open do not require a Cartesian test. */
  if (input == output) {
    if (!scope || !scope->selector)
      return FACT_NO;
    fact_truth_t match = retained_launch_path_scope(
        graph, scope->command, scope->selector, input - 1u, keys);
    return match == FACT_YES  ? FACT_NO
           : match == FACT_NO ? FACT_YES
                              : FACT_UNKNOWN;
  }
  effect_file_key_t a_keys[2], b_keys[2];
  original_file_cover_t a =
      original_file_cover(graph, input - 1u, keys, a_keys);
  original_file_cover_t b =
      original_file_cover(graph, output - 1u, keys, b_keys);
  bool same_phase =
      scope && keys->setup_owners &&
      original_cover_matches_launch(&a, scope->command, keys->setup_owners,
                                    input - 1u, scope->owner) &&
      original_cover_matches_launch(&b, scope->command, keys->setup_owners,
                                    output - 1u, scope->owner);
  unsigned grades = 0;
  for (unsigned i = 0; i < a.count; i++) {
    document_key_view_t left = a.file[i];
    for (unsigned j = 0; j < b.count; j++) {
      if (same_phase && a.cwd[i] != b.cwd[j])
        continue;
      document_key_view_t right = b.file[j];
      if (left.length == FILE_KEY_UNKNOWN || right.length == FILE_KEY_UNKNOWN ||
          left.parent || right.parent)
        return FACT_UNKNOWN;
      fact_truth_t grade = FACT_YES;
      if (left.length == right.length &&
          !memcmp(left.path, right.path, left.length)) {
        if (!scope || !scope->selector)
          grade = FACT_NO;
        else {
          fact_truth_t match = launch_path_selector_test(graph, scope->command,
                                                         scope->selector, left);
          grade = match == FACT_YES  ? FACT_NO
                  : match == FACT_NO ? FACT_YES
                                     : FACT_UNKNOWN;
        }
      }
      grades |= 1u << grade;
      if (grade == FACT_UNKNOWN || (grades & (grades - 1u)))
        return FACT_UNKNOWN;
    }
  }
  return grades == (1u << FACT_YES) ? FACT_YES : FACT_NO;
}

/* Known selected identities contribute once to both bounds. A possible
 * mode on a known identity contributes only once to the upper bound; a
 * later certain slot can promote that identity into the lower bound. */
static SHELL_NONNULL(1, 2, 3, 4) launch_file_slot_span_t
    distinct_auxiliary_file_span(const shell_dep_graph_t *graph,
                                 const shell_dep_cmd_t *cmd,
                                 const sg_effect_clause_t *selector,
                                 document_key_context_t *keys) {
  launch_file_slot_span_t span = {0};
  uint8_t documents[SHELL_DEP_LAUNCH_FD_COUNT], used = 0;
  unsigned certain = 0;
  for (uint32_t slot = 0; slot < SHELL_DEP_LAUNCH_FD_COUNT; ++slot) {
    uint16_t file = cmd->launch_files[slot];
    fact_truth_t grade = select_auxiliary_file(graph, file, selector, slot);
    if (grade == FACT_NO)
      continue;
    if (file == SHELL_DEP_LAUNCH_FILE_UNKNOWN) {
      ++span.upper;
      continue;
    }
    effect_file_key_t scratch;
    document_key_view_t view =
        retained_document_key(graph, file - 1u, keys, &scratch);
    if (view.length == FILE_KEY_UNKNOWN || view.parent) {
      ++span.upper;
      continue;
    }
    if (selector->path &&
        test_file_identity(view.path, view.length, false, selector) == FACT_NO)
      continue;
    uint8_t at = 0;
    while (at < used &&
           lexical_launch_pair_distinct(graph, documents[at], (uint8_t)file,
                                        keys, NULL) != FACT_NO)
      ++at;
    if (at == used) {
      documents[used++] = (uint8_t)file;
      ++span.upper;
    }
    unsigned bit = 1u << at;
    if (grade == FACT_YES && !(certain & bit)) {
      certain |= bit;
      ++span.lower;
    }
  }
  return span;
}

/* Joins in the two descriptor summaries are independent. Require every
 * Cartesian pair to agree on the result; one equal pair is not proof
 * that equal bindings occurred together. */
static SHELL_NONNULL(1, 4) fact_truth_t
    lexical_binding_sets_distinct_scoped(const shell_dep_graph_t *graph,
                                         uint16_t input, uint16_t output,
                                         document_key_context_t *keys,
                                         const launch_pair_scope_t *scope) {
  if (!input || !output)
    return FACT_YES;
  if (input == UINT16_MAX || output == UINT16_MAX)
    return FACT_UNKNOWN;
  if (input <= UINT8_MAX && output <= UINT8_MAX)
    return lexical_launch_pair_distinct(graph, (uint8_t)input, (uint8_t)output,
                                        keys, scope);
  unsigned grades = 0;
  for (; input; input >>= 8)
    for (uint16_t out = output; out; out >>= 8) {
      fact_truth_t grade = lexical_launch_pair_distinct(
          graph, (uint8_t)input, (uint8_t)out, keys, scope);
      if (grade == FACT_UNKNOWN)
        return FACT_UNKNOWN;
      grades |= 1u << grade;
      if (grades == ((1u << FACT_YES) | (1u << FACT_NO)))
        return FACT_UNKNOWN;
    }
  return grades == (1u << FACT_YES) ? FACT_YES : FACT_NO;
}

static SHELL_NONNULL(1, 4) fact_truth_t
    lexical_binding_sets_distinct(const shell_dep_graph_t *graph,
                                  uint16_t input, uint16_t output,
                                  document_key_context_t *keys) {
  return lexical_binding_sets_distinct_scoped(graph, input, output, keys, NULL);
}

static SHELL_NONNULL(1, 3, 4) fact_truth_t
    lexical_launch_files_distinct(const shell_dep_graph_t *graph,
                                  uint32_t owner,
                                  const sg_effect_clause_t *clause,
                                  document_key_context_t *keys) {
  const shell_dep_cmd_t *cmd = &graph->nodes[owner].cmd;
  bool output_pair =
      clause->kind == SG_EFFECT_COMMAND_STDOUT_STDERR_FILES_DISTINCT;
  unsigned right_fd = output_pair ? 1u : clause->output_descriptor - 1u;
  uint16_t input =
      output_pair ? launch_binding_documents(cmd->launch_output_files[0],
                                             whole_launch_output_pair(cmd, 0))
                  : launch_binding_documents(common_launch_input_document(cmd),
                                             whole_launch_stdin_pair(cmd));
  uint16_t output =
      launch_binding_documents(cmd->launch_output_files[right_fd],
                               whole_launch_output_pair(cmd, right_fd));
  launch_pair_scope_t scope = {cmd, clause->path ? clause : NULL, owner};
  return lexical_binding_sets_distinct_scoped(graph, input, output, keys,
                                              &scope);
}

/* Both sides use the same selected mode and lexical document cache.
 * One opaque slot alone does not supply a pair; a definite duplicate
 * dominates uncertainty elsewhere in the capability book. */
static SHELL_NONNULL(1, 2, 3, 4) fact_truth_t
    auxiliary_pairwise_distinct(const shell_dep_graph_t *graph,
                                const shell_dep_cmd_t *cmd,
                                const sg_effect_clause_t *clause,
                                document_key_context_t *keys) {
  uint16_t files[SHELL_DEP_LAUNCH_FD_COUNT];
  fact_truth_t selected[SHELL_DEP_LAUNCH_FD_COUNT];
  uint8_t count = 0;
  fact_truth_t proof = FACT_YES;
  for (uint32_t slot = 0; slot < SHELL_DEP_LAUNCH_FD_COUNT; ++slot) {
    uint16_t file = cmd->launch_files[slot];
    fact_truth_t grade = select_auxiliary_file(graph, file, clause, slot);
    if (grade == FACT_NO)
      continue;
    uint16_t docs = launch_binding_documents(file, 0);
    for (uint8_t prior = 0; prior < count; ++prior) {
      fact_truth_t distinct =
          lexical_binding_sets_distinct(graph, files[prior], docs, keys);
      if (distinct == FACT_NO && selected[prior] == FACT_YES &&
          grade == FACT_YES)
        return FACT_NO;
      if (distinct != FACT_YES)
        proof = FACT_UNKNOWN;
    }
    files[count] = docs;
    selected[count++] = grade;
  }
  return proof;
}

static SHELL_NONNULL(1, 2, 3, 4) fact_truth_t
    auxiliary_peer_distinct(const shell_dep_graph_t *graph,
                            const shell_dep_cmd_t *cmd,
                            const sg_effect_clause_t *clause,
                            document_key_context_t *keys) {
  unsigned fd = clause->auxiliary_peer_descriptor;
  bool auxiliary = clause->kind == SG_EFFECT_AUX_FD_PEER_FILES_DISTINCT;
  unsigned peer_slot =
      auxiliary ? fd - SHELL_DEP_LAUNCH_FD_FIRST : SHELL_DEP_LAUNCH_FD_COUNT;
  uint16_t peer =
      auxiliary ? launch_binding_documents(cmd->launch_files[peer_slot], 0)
      : fd      ? launch_binding_documents(cmd->launch_output_files[fd - 1u],
                                           whole_launch_output_pair(cmd, fd - 1u))
                : launch_binding_documents(common_launch_input_document(cmd),
                                           whole_launch_stdin_pair(cmd));
  if (!peer)
    return FACT_YES;
  fact_truth_t grade = FACT_YES;
  for (uint32_t slot = 0; slot < SHELL_DEP_LAUNCH_FD_COUNT; ++slot) {
    if (slot == peer_slot)
      continue;
    uint16_t file = cmd->launch_files[slot];
    fact_truth_t selected = select_auxiliary_file(graph, file, clause, slot);
    if (selected == FACT_NO)
      continue;
    uint16_t docs = launch_binding_documents(file, 0);
    fact_truth_t distinct =
        lexical_binding_sets_distinct(graph, docs, peer, keys);
    if (distinct == FACT_NO && selected == FACT_YES)
      return FACT_NO;
    if (distinct != FACT_YES)
      grade = FACT_UNKNOWN;
  }
  return grade;
}

/* Shellsplit owns wrapper selection and lexical normalization. This
 * checks a requested path before executable lookup, not the result of it. */
static SHELL_NONNULL(1, 3, 4) fact_truth_t
    executable_request_word(const shell_dep_cmd_t *cmd, bool absolute_only,
                            char word[SG_EFFECT_MAX_PATH + 1u],
                            size_t *length) {
  if (!cmd->effective_command_known)
    return FACT_UNKNOWN;
  if (cmd->effective_command_wrapper == SHELL_DEP_COMMAND_BUILTIN)
    return FACT_NO;
  if (!decode_arg(cmd, cmd->effective_command_token, word,
                  SG_EFFECT_MAX_PATH + 1u, length, NULL))
    return FACT_UNKNOWN;
  if (!*length ||
      (word[0] != '/' && (absolute_only || !memchr(word, '/', *length))))
    return FACT_NO;
  return FACT_YES;
}

/* A selected relative request uses the lexical CWD for that alternative.
 * Absolute operands do not depend on the directory. */
static SHELL_NONNULL(1, 2, 6, 7) fact_truth_t
    executable_request_path(const shell_dep_graph_t *graph, const char *word,
                            size_t length, uint32_t cwd_offset,
                            bool absolute_cwd,
                            char path[SG_EFFECT_MAX_PATH + 1u],
                            size_t *path_length) {
  if (word[0] != '/' && !absolute_cwd)
    return FACT_UNKNOWN;
  shell_dep_doc_t request = operand_file_document_at(
      word, (uint32_t)length, cwd_offset, absolute_cwd, absolute_cwd);
  shell_dep_file_identity_t identity;
  if (!resolved_effect_path(graph, &request, path, &identity) ||
      identity.has_parent_component)
    return FACT_UNKNOWN;
  if (identity.requires_directory)
    return FACT_NO;
  *path_length = identity.length;
  return FACT_YES;
}

static SHELL_NONNULL(1, 2, 4, 5) fact_truth_t
    executable_request_identity(const shell_dep_graph_t *graph,
                                const shell_dep_cmd_t *cmd, bool absolute_only,
                                char path[SG_EFFECT_MAX_PATH + 1u],
                                size_t *path_length) {
  char word[SG_EFFECT_MAX_PATH + 1u];
  size_t length;
  fact_truth_t grade =
      executable_request_word(cmd, absolute_only, word, &length);
  return grade == FACT_YES
             ? executable_request_path(graph, word, length, cmd->cwd_offset,
                                       cmd->cwd_absolute, path, path_length)
             : grade;
}

static SHELL_NONNULL(1, 3) fact_truth_t
    executable_request_scope(const char *path, size_t path_length,
                             const sg_effect_clause_t *clause) {
  if (clause->kind == SG_EFFECT_COMMAND_EXPLICIT_EXECUTABLE_PATH_IS)
    return path_length == clause->path_length &&
                   !memcmp(path, clause->path, path_length)
               ? FACT_YES
               : FACT_NO;
  if (clause->kind == SG_EFFECT_COMMAND_EXPLICIT_EXECUTABLE_PATH_IN_TREES)
    return path_in_framed_trees(path, path_length, clause->path,
                                clause->path_length, true)
               ? FACT_YES
               : FACT_NO;
  if (path_length <= clause->path_length)
    return FACT_NO;
  return path_in_lexical_tree(path, path_length, clause->path,
                              clause->path_length)
             ? FACT_YES
             : FACT_NO;
}

static SHELL_NONNULL(1, 2, 3) fact_truth_t
    executable_request_test(const shell_dep_graph_t *graph,
                            const shell_dep_cmd_t *cmd,
                            const sg_effect_clause_t *clause) {
  char word[SG_EFFECT_MAX_PATH + 1u];
  size_t length;
  fact_truth_t grade = executable_request_word(
      cmd, clause->kind == SG_EFFECT_COMMAND_EXECUTABLE_REQUEST_IN_TREE, word,
      &length);
  if (grade != FACT_YES)
    return grade;
  uint16_t alternate = word[0] == '/' ? 0 : cmd->cwd_alternate;
  char path[SG_EFFECT_MAX_PATH + 1u];
  size_t path_length;
  grade = executable_request_path(graph, word, length, cmd->cwd_offset,
                                  cmd->cwd_absolute || alternate, path,
                                  &path_length);
  if (grade == FACT_YES)
    grade = executable_request_scope(path, path_length, clause);
  if (!alternate || grade == FACT_UNKNOWN)
    return grade;
  fact_truth_t other = executable_request_path(
      graph, word, length, alternate - 1u, true, path, &path_length);
  if (other == FACT_YES)
    other = executable_request_scope(path, path_length, clause);
  return grade == other ? grade : FACT_UNKNOWN;
}

/* An unresolved or relative CWD supplies no absolute policy root. */
static SHELL_NONNULL(1, 2) sg_effect_operand_bytes_t
    command_cwd_bytes(const shell_dep_graph_t *graph,
                      const shell_dep_cmd_t *command) {
  if (!command->cwd_known || !command->cwd_absolute)
    return (sg_effect_operand_bytes_t){0};
  const char *path = graph->cwd_buf.data + command->cwd_offset;
  return (sg_effect_operand_bytes_t){path, strlen(path)};
}

/* Project the invocation's proved lexical CWD into a fixed-tree
 * selector. Do not resolve runtime aliases or rebase a retained open. */
static SHELL_NONNULL(1, 2,
                     3) bool launch_cwd_tree(const shell_dep_graph_t *graph,
                                             const shell_dep_cmd_t *cmd,
                                             sg_effect_clause_t *tree) {
  sg_effect_operand_bytes_t cwd = command_cwd_bytes(graph, cmd);
  if (!cwd.data || !valid_path_components(cwd.data, cwd.length, true))
    return false;
  *tree = (sg_effect_clause_t){
      .kind = SG_EFFECT_COMMAND_STDIN_FILE_IN_TREE,
      .path = cwd.data,
      .path_length = cwd.length,
  };
  return true;
}

static SHELL_NONNULL(2, 3, 4) bool relative_open_selector(
    sg_effect_operand_bytes_t cwd, const sg_effect_clause_t *selector,
    char root[SG_EFFECT_MAX_PATH + 1u], sg_effect_clause_t *absolute);

/* A directory cover supplies two genuine absolute invocation lanes even
 * when the joined single-CWD view is unknown. */
static SHELL_NONNULL(1, 2, 3, 5, 6) bool launch_relative_scope_lane(
    const shell_dep_graph_t *graph, const shell_dep_cmd_t *cmd,
    const sg_effect_clause_t *selector, unsigned lane,
    sg_effect_clause_t *lexical, char root[SG_EFFECT_MAX_PATH + 1u]) {
  sg_effect_operand_bytes_t cwd;
  if (cmd->cwd_alternate) {
    uint32_t offset = lane ? cmd->cwd_alternate - 1u : cmd->cwd_offset;
    const char *path = graph->cwd_buf.data + offset;
    cwd = (sg_effect_operand_bytes_t){path, strlen(path)};
  } else {
    cwd = command_cwd_bytes(graph, cmd);
  }
  return relative_open_selector(cwd, selector, root, lexical);
}

/* Original document normalization and invocation-relative scope have
 * different anchors. Neither operation performs filesystem resolution. */
static SHELL_NONNULL(1, 2, 3) fact_truth_t
    launch_path_selector_test(const shell_dep_graph_t *graph,
                              const shell_dep_cmd_t *cmd,
                              const sg_effect_clause_t *selector,
                              document_key_view_t view) {
  if (!selector->scope_path_at_command_cwd)
    return test_file_identity(view.path, view.length, view.parent, selector);
  sg_effect_clause_t lexical;
  char root[SG_EFFECT_MAX_PATH + 1u];
  if (!launch_relative_scope_lane(graph, cmd, selector, 0, &lexical, root))
    return FACT_UNKNOWN;
  fact_truth_t first =
      test_file_identity(view.path, view.length, view.parent, &lexical);
  if (!cmd->cwd_alternate || first == FACT_UNKNOWN)
    return first;
  if (!launch_relative_scope_lane(graph, cmd, selector, 1, &lexical, root))
    return FACT_UNKNOWN;
  return first == test_file_identity(view.path, view.length, view.parent,
                                     &lexical)
             ? first
             : FACT_UNKNOWN;
}

/* Compare only the part under the anchored CWD, without materializing
 * a second set of absolute roots. The original open or request supplies
 * the absolute, parent-free file identity. */
static SHELL_NONNULL(3) fact_truth_t
    relative_root_union_test(document_key_view_t file,
                             sg_effect_operand_bytes_t cwd,
                             const sg_effect_operand_bytes_t *roots,
                             size_t count, bool outside) {
  if (!cwd.data || file.parent || file.length == FILE_KEY_UNKNOWN)
    return FACT_UNKNOWN;
  bool member = false;
  if (path_in_lexical_tree(file.path, file.length, cwd.data, cwd.length)) {
    size_t skip = cwd.length + (cwd.length > 1u && file.length > cwd.length);
    for (size_t j = 0; j < count; ++j) {
      sg_effect_operand_bytes_t root = roots[j];
      if ((root.length == 1u && root.data[0] == '.') ||
          path_in_lexical_tree(file.path + skip, file.length - skip, root.data,
                               root.length)) {
        member = true;
        break;
      }
    }
  }
  return member != outside ? FACT_YES : FACT_NO;
}

/* Two covered directories and two original open paths need not vary
 * together. Align their lanes only with that invocation's setup proof. */
static SHELL_NONNULL(1, 2, 3, 5) fact_truth_t
    relative_launch_root_union(const shell_dep_graph_t *graph,
                               const shell_dep_cmd_t *cmd,
                               const sg_effect_clause_t *selector,
                               uint32_t document,
                               document_key_context_t *keys) {
  uint16_t alternate = cmd->cwd_alternate;
  if (!alternate && (!cmd->cwd_known || !cmd->cwd_absolute))
    return FACT_UNKNOWN;
  sg_effect_operand_bytes_t cwd[2], roots[EFFECT_PATH_ROOT_LIMIT];
  unsigned lanes = 1u + !!alternate;
  for (unsigned lane = 0; lane < lanes; ++lane) {
    const char *path =
        graph->cwd_buf.data + (lane ? alternate - 1u : cmd->cwd_offset);
    size_t length = strlen(path);
    if (!valid_path_components(path, length, true))
      return FACT_UNKNOWN;
    cwd[lane] = (sg_effect_operand_bytes_t){path, length};
  }
  size_t count =
      read_framed_path_roots(selector->path, selector->path_length, roots);
  effect_file_key_t scratch[2];
  original_file_cover_t cover =
      original_file_cover(graph, document, keys, scratch);
  uint8_t opener = keys->setup_owners ? keys->setup_owners[document] : 0u;
  bool correlated = alternate && opener && opener != UINT8_MAX &&
                    &graph->nodes[opener - 1u].cmd == cmd &&
                    original_cover_matches_launch(
                        &cover, cmd, keys->setup_owners, document, opener - 1u);
  unsigned grades = 0;
  for (unsigned j = 0; j < cover.count; ++j) {
    for (unsigned lane = 0; lane < lanes; ++lane) {
      if (correlated &&
          cover.cwd[j] != (lane ? alternate - 1u : cmd->cwd_offset))
        continue;
      fact_truth_t grade = relative_root_union_test(cover.file[j], cwd[lane],
                                                    roots, count, false);
      if (grade == FACT_UNKNOWN)
        return FACT_UNKNOWN;
      grades |= 1u << grade;
    }
  }
  return grades == (1u << FACT_YES)  ? FACT_YES
         : grades == (1u << FACT_NO) ? FACT_NO
                                     : FACT_UNKNOWN;
}

/* A descriptor's original open and a later launch's directory need not
 * share a route. Evaluate every possible launch root against the original
 * path cover without turning scope agreement into a file identity. */
static SHELL_NONNULL(1, 2, 3, 5) fact_truth_t
    retained_launch_path_scope(const shell_dep_graph_t *graph,
                               const shell_dep_cmd_t *cmd,
                               const sg_effect_clause_t *selector,
                               uint32_t document,
                               document_key_context_t *keys) {
  if (!selector->scope_path_at_command_cwd)
    return retained_path_test(graph, selector, document, keys);
  if (launch_tree_union_kind(selector->kind) && selector->launch_root_union)
    return relative_launch_root_union(graph, cmd, selector, document, keys);
  effect_file_key_t scratch;
  document_key_view_t view =
      retained_document_key(graph, document, keys, &scratch);
  if (view.length != FILE_KEY_UNKNOWN ||
      !graph->nodes[document].doc.cwd_alternate)
    return launch_path_selector_test(graph, cmd, selector, view);
  const shell_dep_doc_t *doc = &graph->nodes[document].doc;
  uint8_t opener = keys->setup_owners ? keys->setup_owners[document] : 0u;
  if (cmd->cwd_alternate && opener && opener != UINT8_MAX &&
      &graph->nodes[opener - 1u].cmd == cmd) {
    effect_file_key_t candidates[2];
    original_file_cover_t cover =
        original_file_cover(graph, document, keys, candidates);
    if (original_cover_matches_launch(&cover, cmd, keys->setup_owners, document,
                                      opener - 1u)) {
      unsigned grades = 0;
      for (unsigned j = 0; j < 2; j++) {
        unsigned lane = cover.cwd[j] != cmd->cwd_offset;
        sg_effect_clause_t lexical;
        char root[SG_EFFECT_MAX_PATH + 1u];
        if (!launch_relative_scope_lane(graph, cmd, selector, lane, &lexical,
                                        root))
          return FACT_UNKNOWN;
        document_key_view_t file = cover.file[j];
        fact_truth_t grade =
            test_file_identity(file.path, file.length, file.parent, &lexical);
        if (grade == FACT_UNKNOWN)
          return FACT_UNKNOWN;
        grades |= 1u << grade;
      }
      return grades == (1u << FACT_YES)  ? FACT_YES
             : grades == (1u << FACT_NO) ? FACT_NO
                                         : FACT_UNKNOWN;
    }
  }
  sg_effect_clause_t lexical;
  char root[SG_EFFECT_MAX_PATH + 1u];
  if (!launch_relative_scope_lane(graph, cmd, selector, 0, &lexical, root))
    return FACT_UNKNOWN;
  fact_truth_t first = test_file_cwd_cover(graph, doc, &lexical, false);
  if (!cmd->cwd_alternate || first == FACT_UNKNOWN)
    return first;
  if (!launch_relative_scope_lane(graph, cmd, selector, 1, &lexical, root))
    return FACT_UNKNOWN;
  return first == test_file_cwd_cover(graph, doc, &lexical, false)
             ? first
             : FACT_UNKNOWN;
}

/* A finite set covers alternatives, not multiple writes on one route.
 * Compare every member to each authorized root. Agreement on scope is not
 * equality of the surviving bindings or of the launching directories. */
static SHELL_NONNULL(1, 2, 3, 5) fact_truth_t
    retained_launch_path_alternatives(const shell_dep_graph_t *graph,
                                      const shell_dep_cmd_t *cmd,
                                      const sg_effect_clause_t *clause,
                                      uint16_t pair,
                                      document_key_context_t *keys) {
  if (!pair || pair == UINT16_MAX)
    return FACT_UNKNOWN;
  fact_truth_t first =
      retained_launch_path_scope(graph, cmd, clause, (uint8_t)pair - 1u, keys);
  uint8_t second = (uint8_t)(pair >> 8);
  if (!second || first == FACT_UNKNOWN)
    return first;
  fact_truth_t other =
      retained_launch_path_scope(graph, cmd, clause, second - 1u, keys);
  return first == other ? first : FACT_UNKNOWN;
}

/* A selected auxiliary role exposes one document, not a byte use or
 * an inherited descriptor outside the graph's tracking contract. */
static SHELL_NONNULL(1, 2, 3, 4, 5, 6) fact_truth_t
    project_auxiliary_route_binding(const shell_dep_graph_t *graph,
                                    const shell_dep_cmd_t *cmd,
                                    const sg_effect_clause_t *clause,
                                    document_key_context_t *keys,
                                    effect_file_key_t *scratch,
                                    document_key_view_t *view) {
  uint32_t slot = clause->auxiliary_descriptor - SHELL_DEP_LAUNCH_FD_FIRST;
  uint16_t file = cmd->launch_files[slot];
  fact_truth_t selected = select_auxiliary_file(graph, file, clause, slot);
  if (selected == FACT_NO)
    return FACT_NO;
  if (file == SHELL_DEP_LAUNCH_FILE_UNKNOWN) {
    *view = (document_key_view_t){scratch->bytes, FILE_KEY_UNKNOWN, false};
    return FACT_UNKNOWN;
  }
  *view = retained_document_key(graph, file - 1u, keys, scratch);
  fact_truth_t scope =
      retained_launch_path_scope(graph, cmd, clause, file - 1u, keys);
  return selected < scope ? selected : scope;
}

/* Both fixed and invocation-relative roots use the same normalized
 * post-setup document alternatives. The original open owns the CWD
 * used to resolve each file. A missing file is not an escaping file. */
static SHELL_NONNULL(1, 2, 3, 5) fact_truth_t
    launch_binding_tree_test(const shell_dep_graph_t *graph,
                             const shell_dep_cmd_t *cmd,
                             const sg_effect_clause_t *clause,
                             bool allow_nonfile, document_key_context_t *keys) {
  if (auxiliary_route_binding_kind(clause->kind)) {
    effect_file_key_t scratch;
    document_key_view_t view;
    return project_auxiliary_route_binding(graph, cmd, clause, keys, &scratch,
                                           &view);
  }
  bool input = clause->kind == SG_EFFECT_COMMAND_STDIN_FILE_IN_CWD_TREE ||
               clause->kind == SG_EFFECT_COMMAND_STDIN_FILE_IN_TREE ||
               clause->kind == SG_EFFECT_COMMAND_STDIN_FILE_IN_TREE_OR_ROUTES;
  unsigned fd = input ? 0u : clause->output_descriptor - 1u;
  bool cwd_root = launch_cwd_file_kind(clause->kind) ||
                  (launch_output_mode_tree_kind(clause->kind) && !clause->path);
  sg_effect_clause_t lexical = {
      .kind = SG_EFFECT_COMMAND_STDIN_FILE_IN_TREE,
      .scope_path_at_command_cwd = true,
      .path = ".",
      .path_length = 1u,
  };
  if (cwd_root)
    clause = &lexical;
  uint16_t docs =
      clause->kind == SG_EFFECT_COMMAND_STDIN_FILE_IN_TREE_OR_ROUTES
          ? launch_binding_documents(0, cmd->launch_stdin_alternatives)
      : clause->kind == SG_EFFECT_COMMAND_OUTPUT_FILE_MODE_IN_TREE_OR_ROUTES
          ? launch_binding_documents(0, cmd->launch_output_alternatives[fd])
      : input ? launch_binding_documents(common_launch_input_document(cmd),
                                         whole_launch_stdin_pair(cmd))
              : launch_binding_documents(cmd->launch_output_files[fd],
                                         whole_launch_output_pair(cmd, fd));
  if (!docs)
    return allow_nonfile ? FACT_YES : FACT_NO;
  return retained_launch_path_alternatives(graph, cmd, clause, docs, keys);
}

static unsigned route_class_grades(uint8_t present, uint8_t allowed) {
  return (present & allowed ? 1u << FACT_YES : 0u) |
         (present & ~allowed ? 1u << FACT_NO : 0u);
}

static fact_truth_t resolve_route_grades(unsigned grades) {
  return grades == (1u << FACT_YES)  ? FACT_YES
         : grades == (1u << FACT_NO) ? FACT_NO
                                     : FACT_UNKNOWN;
}

/* Grade the union of possible launch classes without flattening
 * a scoped pathname into the nonfile whitelist. A partly captured
 * combination cannot prove either a mismatch or universal compliance. */
static SHELL_NONNULL(1, 2, 3, 4) fact_truth_t
    scoped_stdin_route_test(const shell_dep_graph_t *graph,
                            const shell_dep_cmd_t *cmd,
                            const sg_effect_clause_t *clause,
                            document_key_context_t *keys) {
  uint8_t routes = cmd->launch_stdin_routes;
  if (!routes || (routes & SHELL_DEP_LAUNCH_STDIN_UNKNOWN))
    return FACT_UNKNOWN;
  uint8_t nonfile = routes & ~SHELL_DEP_LAUNCH_STDIN_FILE;
  unsigned grades =
      route_class_grades(nonfile, (uint8_t)clause->allowed_stdin_routes);
  if (routes & SHELL_DEP_LAUNCH_STDIN_FILE)
    grades |= 1u << launch_binding_tree_test(graph, cmd, clause, false, keys);
  return resolve_route_grades(grades);
}

static SHELL_NONNULL(1, 2, 3, 4) fact_truth_t
    scoped_output_route_test(const shell_dep_graph_t *graph,
                             const shell_dep_cmd_t *cmd,
                             const sg_effect_clause_t *clause,
                             document_key_context_t *keys) {
  uint8_t routes = cmd->launch_output_modes[clause->output_descriptor - 1u];
  if (!routes || (routes & SHELL_DEP_LAUNCH_WRITE_UNKNOWN))
    return FACT_UNKNOWN;
  uint8_t files = routes & SHELL_DEP_LAUNCH_WRITE_FILE;
  unsigned grades = route_class_grades(routes & ~SHELL_DEP_LAUNCH_WRITE_FILE,
                                       clause->allowed_nonfile_output_routes);
  if (files) {
    fact_truth_t mode = resolve_route_grades(
        route_class_grades(files, clause->scoped_output_file_modes));
    if (mode != FACT_NO) {
      fact_truth_t path =
          launch_binding_tree_test(graph, cmd, clause, false, keys);
      if (path < mode)
        mode = path;
    }
    grades |= 1u << mode;
  }
  return resolve_route_grades(grades);
}

static SHELL_NONNULL(1, 3) fact_truth_t
    test_cwd_path(const char *path, size_t path_length,
                  const sg_effect_clause_t *clause) {
  if (cwd_tree_kind(clause->kind)) {
    if (!valid_path_components(path, path_length, true))
      return FACT_UNKNOWN;
    bool contained = cwd_tree_union_kind(clause->kind)
                         ? path_in_framed_trees(path, path_length, clause->path,
                                                clause->path_length, false)
                         : path_in_lexical_tree(path, path_length, clause->path,
                                                clause->path_length);
    bool outside = clause->kind == SG_EFFECT_CWD_OUTSIDE_TREE ||
                   clause->kind == SG_EFFECT_CWD_OUTSIDE_TREES;
    return contained != outside ? FACT_YES : FACT_NO;
  }
  bool same = path_length == clause->path_length &&
              !memcmp(path, clause->path, clause->path_length);
  return (same != (clause->kind == SG_EFFECT_CWD_IS_NOT)) ? FACT_YES : FACT_NO;
}

static fact_truth_t property_test(const shell_dep_graph_t *g,
                                  const sg_effect_clause_t *c, uint32_t owner,
                                  document_key_context_t *keys) {
  const shell_dep_cmd_t *cmd = &g->nodes[owner].cmd;
  if (launch_cwd_file_kind(c->kind) || route_binding_kind(c->kind))
    return launch_binding_tree_test(g, cmd, c, false, keys);
  if (c->kind == SG_EFFECT_COMMAND_STDIN_FILE_IN_TREE_OR_ROUTES)
    return scoped_stdin_route_test(g, cmd, c, keys);
  if (stdin_requirement_kind(c->kind))
    return launch_stdin_allowed(cmd->launch_stdin_routes,
                                c->kind == SG_EFFECT_COMMAND_STDIN_EXPLICIT
                                    ? SHELL_DEP_LAUNCH_STDIN_EXPLICIT
                                    : (uint8_t)c->allowed_stdin_routes);
  if (executable_path_kind(c->kind))
    return executable_request_test(g, cmd, c);
  if (stdio_file_disjoint_kind(c->kind))
    return lexical_launch_files_distinct(g, owner, c, keys);
  if (c->kind == SG_EFFECT_AUX_FD_FILES_PAIRWISE_DISTINCT)
    return auxiliary_pairwise_distinct(g, cmd, c, keys);
  if (auxiliary_disjoint_kind(c->kind))
    return auxiliary_peer_distinct(g, cmd, c, keys);
  if (launch_output_file_kind(c->kind)) {
    unsigned fd = c->output_descriptor - 1u;
    if (c->kind == SG_EFFECT_COMMAND_OUTPUT_FILE_MODE_IN_TREE_OR_ROUTES)
      return scoped_output_route_test(g, cmd, c, keys);
    if (c->kind == SG_EFFECT_COMMAND_OUTPUT_ROUTES)
      return launch_routes_allowed(cmd->launch_output_modes[fd],
                                   (uint8_t)c->allowed_output_routes,
                                   SHELL_DEP_LAUNCH_WRITE_UNKNOWN);
    fact_truth_t mode = FACT_YES;
    if (launch_output_append_kind(c->kind) ||
        c->kind == SG_EFFECT_COMMAND_OUTPUT_FILE_MODE_IN_TREE) {
      mode = output_open_mode_test(cmd, c);
      if (mode == FACT_NO ||
          (!c->path && c->kind == SG_EFFECT_COMMAND_OUTPUT_APPEND))
        return mode;
    }
    fact_truth_t path = launch_binding_tree_test(g, cmd, c, false, keys);
    return mode < path ? mode : path;
  }
  if (c->kind == SG_EFFECT_COMMAND_OUTPUTS_SEPARATE) {
    uint8_t relation = cmd->launch_output_relation;
    if (relation == SHELL_DEP_LAUNCH_OUTPUT_SEPARATE)
      return FACT_YES;
    if (relation == SHELL_DEP_LAUNCH_OUTPUT_SHARED)
      return FACT_NO;
    return FACT_UNKNOWN;
  }
  if (c->kind == SG_EFFECT_ASYNC_COMMAND)
    return cmd->backgrounded ? FACT_YES : FACT_NO;
  if (launch_file_kind(c->kind))
    return launch_file_test(g, cmd, c, keys);
  if (cmd->cwd_alternate) {
    const char *first = g->cwd_buf.data + cmd->cwd_offset;
    const char *second = g->cwd_buf.data + cmd->cwd_alternate - 1u;
    fact_truth_t truth = test_cwd_path(first, strlen(first), c);
    return truth == test_cwd_path(second, strlen(second), c) ? truth
                                                             : FACT_UNKNOWN;
  }
  sg_effect_operand_bytes_t cwd = command_cwd_bytes(g, cmd);
  return cwd.data ? test_cwd_path(cwd.data, cwd.length, c) : FACT_UNKNOWN;
}

/* Shape membership and extraction are distinct facts about one argv.
 * Only reuse a definite membership result for the identical policy. */
static SHELL_NONNULL(1) fact_truth_t
    shape_membership(const sg_effect_clause_t *clause, operand_shape_t shape) {
  if (shape != SHAPE_UNPROVED &&
      clause->owner_policy == clause->operand_model->shape_policy)
    return shape == SHAPE_MATCHED ? FACT_YES : FACT_NO;
  return FACT_UNKNOWN;
}

static SHELL_NONNULL(1, 2, 4) fact_truth_t
    modeled_operand_subject(const shell_dep_node_t *node,
                            const sg_effect_clause_t *clause,
                            operand_shape_t shape, sg_error_t *error,
                            command_subject_index_t *subjects) {
  fact_truth_t proof = shape_membership(clause, shape);
  if (proof != FACT_UNKNOWN)
    return proof;
  return memoized_command_test(subjects, node, clause->owner_policy, error);
}

/* A positive predicate needs no owner lookup. Otherwise exact owner
 * mismatch is not a violation, and uncertainty can never become a proved
 * violation. The occurrence already passed direct-command admission. */
static SHELL_NONNULL(1, 2, 5, 6) fact_truth_t
    operand_requirement_violation(const shell_dep_node_t *node,
                                  const sg_effect_clause_t *clause,
                                  operand_shape_t shape, fact_truth_t proof,
                                  sg_error_t *error,
                                  command_subject_index_t *subjects) {
  if (proof == FACT_YES)
    return FACT_NO;
  fact_truth_t subject =
      modeled_operand_subject(node, clause, shape, error, subjects);
  if (subject == FACT_NO)
    return FACT_NO;
  return proof == FACT_NO && subject == FACT_YES ? FACT_YES : FACT_UNKNOWN;
}

/* Extract a nonempty value from a complete field with the declared marker.
 * The opaque sentinel takes precedence over an attached operand prefix.
 * File identity, command behavior and operand type are not inferred. */
static SHELL_NONNULL(1, 2, 3) bool modeled_operand_bytes(
    const sg_effect_operand_model_t *model, const char *word,
    const operand_selection_t *selection, size_t *length) {
  size_t len = selection->length, skip = model->operand_prefix.length;
  if (len == SIZE_MAX || len <= skip ||
      operand_prefix(word, len, model->unresolved_prefix) ||
      (skip && !operand_prefix(word, len, model->operand_prefix)))
    return false;
  *length = len - skip;
  return true;
}

/* Keep validating the spelling even after exceeding the upper bound.
 * A huge integer is a known mismatch; an integer prefix with junk is not. */
static SHELL_NONNULL(1) fact_truth_t
    decimal_interval(const char *digits, size_t length, size_t low,
                     size_t high) {
  size_t value = 0, cutoff = high / 10u, last = high % 10u;
  bool above = false;
  for (size_t i = 0; i < length; ++i) {
    unsigned digit = (unsigned char)digits[i] - (unsigned)'0';
    if (digit > 9u)
      return FACT_UNKNOWN;
    if (!above) {
      above = value > cutoff || (value == cutoff && digit > last);
      if (!above)
        value = value * 10u + digit;
    }
  }
  return above || value < low ? FACT_NO : FACT_YES;
}

/* Compare an authored fraction with remainder/scale by long division.
 * Ten bounded additions avoid overflow even when scale is SIZE_MAX. */
static SHELL_NONNULL(1) int decimal_fraction_compare(const char *text,
                                                     size_t count,
                                                     size_t remainder,
                                                     size_t scale) {
  for (size_t j = 0; j < count; ++j) {
    unsigned coefficient = 0;
    size_t next = 0;
    for (unsigned k = 0; k < 10u; ++k) {
      if (next >= scale - remainder) {
        next -= scale - remainder;
        ++coefficient;
      } else {
        next += remainder;
      }
    }
    unsigned digit = (unsigned char)text[j] - (unsigned)'0';
    if (digit != coefficient)
      return digit < coefficient ? -1 : 1;
    remainder = next;
  }
  return remainder ? -1 : 0;
}

/* Allowing lexical prefixes is explicit; sentinels always require
 * full identity. Framing and nonempty prefixes were validated on install. */
static bool setting_value_in_set(sg_effect_operand_bytes_t value,
                                 sg_effect_operand_bytes_t set, bool prefixes) {
  shell_netstring_iter_t iter;
  shell_netstring_iter_init(&iter, (const unsigned char *)set.data, set.length);
  shell_netstring_view_t field;
  while (shell_netstring_iter_next(&iter, &field) == SHELL_NETSTRING_OK)
    if (value.length >= field.payload_length &&
        (prefixes || value.length == field.payload_length) &&
        !memcmp(value.data, field.payload, field.payload_length))
      return true;
  return false;
}

/* Compare in unscaled units so even a very large request remains gradeable.
 * The suffix grammar was validated when the policy was installed. An
 * unlisted suffix or malformed fraction does not identify a quantity. */
static SHELL_NONNULL(1) fact_truth_t
    decimal_quantity_test(const char *text, size_t length, size_t low,
                          size_t high, sg_effect_operand_bytes_t units,
                          unsigned maximum_fraction_digits,
                          sg_effect_operand_bytes_t unbounded) {
  if (unbounded.length &&
      setting_value_in_set((sg_effect_operand_bytes_t){text, length}, unbounded,
                           false))
    return FACT_NO;
  if (!units.length && !maximum_fraction_digits)
    return decimal_interval(text, length, low, high);
  size_t end = 0, whole = 0;
  bool above = false;
  while (end < length) {
    unsigned digit = (unsigned char)text[end] - (unsigned)'0';
    if (digit > 9u)
      break;
    above |= whole > (SIZE_MAX - digit) / 10u;
    if (!above)
      whole = whole * 10u + digit;
    ++end;
  }
  if (!end)
    return FACT_UNKNOWN;
  size_t fraction = end;
  if (end < length && text[end] == '.') {
    fraction = ++end;
    while (end < length && (unsigned char)text[end] - (unsigned)'0' <= 9u)
      ++end;
    if (end == fraction || end - fraction > maximum_fraction_digits)
      return FACT_UNKNOWN;
  }
  size_t scale = !units.length && end == length;
  if (units.length) {
    shell_netstring_iter_t iter;
    shell_netstring_iter_init(&iter, (const unsigned char *)units.data,
                              units.length);
    shell_netstring_view_t suffix, factor;
    while (shell_netstring_iter_next(&iter, &suffix) == SHELL_NETSTRING_OK) {
      if (shell_netstring_iter_next(&iter, &factor) != SHELL_NETSTRING_OK)
        break;
      if (suffix.payload_length == length - end &&
          !memcmp(suffix.payload, text + end, suffix.payload_length)) {
        scale = decimal_unit_scale(&factor);
        break;
      }
    }
  }
  if (!scale)
    return FACT_UNKNOWN;
  if (above || whole < low / scale || whole > high / scale)
    return FACT_NO;
  size_t fraction_count = end - fraction;
  if ((whole == low / scale &&
       decimal_fraction_compare(text + fraction, fraction_count, low % scale,
                                scale) < 0) ||
      (whole == high / scale &&
       decimal_fraction_compare(text + fraction, fraction_count, high % scale,
                                scale) > 0))
    return FACT_NO;
  return FACT_YES;
}

/* Shape policies declare a numeric mode spelling. Symbolic modes and
 * malformed or wider fields are not silently parsed as a numeric prefix. */
static SHELL_NONNULL(1) fact_truth_t
    octal_mode_test(const char *digits, size_t length, size_t required,
                    size_t allowed) {
  if (!length || length > 4)
    return FACT_UNKNOWN;
  unsigned mode = 0;
  for (size_t j = 0; j < length; ++j) {
    unsigned digit = (unsigned char)digits[j] - (unsigned)'0';
    if (digit > 7u)
      return FACT_UNKNOWN;
    mode = (mode << 3) | digit;
  }
  return (mode & required) == required && !(mode & ~allowed) ? FACT_YES
                                                             : FACT_NO;
}

/* Compare one certified operand. Neither a destination string nor a
 * numeric interval implies the external command actually obeys it. */
static fact_truth_t modeled_value_requirement(const shell_dep_node_t *node,
                                              const sg_effect_clause_t *c,
                                              operand_storage_t *storage,
                                              sg_error_t *error,
                                              command_subject_index_t *subjects,
                                              uint32_t *slot) {
  const sg_effect_operand_model_t *model = c->operand_model;
  operand_selection_t selection;
  bool candidate = model->data_window_marker.length
                       ? read_marked_operand(node, model, storage, subjects,
                                             &selection, error, false)
                       : read_modeled_operand(node, model, storage->data,
                                              sizeof(storage->data), &selection,
                                              (sg_effect_operand_bytes_t){0},
                                              error, subjects, false);
  if (!candidate)
    return FACT_NO;
  size_t length;
  fact_truth_t proof = FACT_UNKNOWN;
  if (modeled_operand_bytes(model, storage->data, &selection, &length)) {
    if (slot)
      *slot = selection.slot;
    const char *value = storage->data + model->operand_prefix.length;
    if (c->kind == SG_EFFECT_COMMAND_DECIMAL_IN_RANGE)
      proof = decimal_quantity_test(value, length, c->minimum_decimal,
                                    c->maximum_decimal, model->decimal_units,
                                    model->maximum_fraction_digits,
                                    model->decimal_unbounded_values);
    else if (c->kind == SG_EFFECT_COMMAND_OCTAL_MODE_MASK)
      proof = octal_mode_test(value, length, c->required_mode_bits,
                              c->allowed_mode_bits);
    else
      proof = length == c->destination_length &&
                      !memcmp(value, c->destination, length)
                  ? FACT_YES
                  : FACT_NO;
  }
  if (proof == FACT_YES)
    return FACT_NO;
  if (*error != SG_OK || !direct_operand_owner(&node->cmd))
    return FACT_UNKNOWN;
  return operand_requirement_violation(node, c, selection.shape, proof, error,
                                       subjects);
}

/* The declared grammar is certified by shape membership; mismatched
 * placements violate this configured rule, not a generic assertion about
 * how a command would have parsed an arbitrary option. */
static fact_truth_t
data_argument_requirement(const shell_dep_node_t *node,
                          const sg_effect_clause_t *c,
                          operand_storage_t *storage, sg_error_t *error,
                          command_subject_index_t *subjects) {
  const sg_effect_operand_model_t *model = c->operand_model;
  sg_effect_operand_bytes_t marker = {c->argument_marker,
                                      c->argument_marker_length};
  operand_selection_t selection;
  if (!read_modeled_operand(node, model, storage->data, sizeof(storage->data),
                            &selection, marker, error, subjects, false))
    return FACT_NO;
  bool known = selection.length != SIZE_MAX;
  if (known && (marker.length ? selection.after_marker
                              : operand_prefix(storage->data, selection.length,
                                               model->operand_prefix)))
    return FACT_NO;
  if (*error != SG_OK || !direct_operand_owner(&node->cmd))
    return FACT_UNKNOWN;
  return operand_requirement_violation(node, c, selection.shape,
                                       known ? FACT_NO : FACT_UNKNOWN, error,
                                       subjects);
}

typedef struct {
  const char *path;
  size_t length;
  operand_shape_t shape;
  bool parent, outside;
  sg_effect_operand_bytes_t cwd_relative;
} file_projection_t;

static SHELL_NONNULL(1, 2, 4, 5, 6, 7) file_projection_t
    project_file_requirement(const shell_dep_graph_t *graph,
                             const sg_effect_operand_model_t *model,
                             uint32_t owner, operand_storage_t *storage,
                             effect_file_key_t *key, sg_error_t *error,
                             command_subject_index_t *subjects) {
  effect_fact_t fact;
  if (!project_operand(graph, owner, model, true, &fact, storage, error,
                       subjects))
    return (file_projection_t){.outside = true};
  key->length = FILE_KEY_UNREAD;
  resolve_file_key(graph, fact.document, key);
  sg_effect_operand_bytes_t relative = {0};
  if (key->length == FILE_KEY_UNKNOWN && fact.document &&
      graph->nodes[owner].cmd.cwd_alternate)
    relative = (sg_effect_operand_bytes_t){fact.document->value,
                                           fact.document->value_len};
  return (file_projection_t){.path = key->bytes,
                             .length = key->length,
                             .shape = fact.shape,
                             .parent = key->has_parent_component,
                             .cwd_relative = relative};
}

/* Indexed by owner for the active immutable model. Store just the path
 * payload, not a document per owner. Oversized aggregate projections fall
 * back to the same cold renderer and never lose proof. */
enum { FILE_PROJECTION_BYTES = 8192 };
enum file_projection_kind {
  FILE_PROJECTION_UNTESTED = 0,
  FILE_PROJECTION_OUTSIDE,
  FILE_PROJECTION_UNKNOWN,
  FILE_PROJECTION_KNOWN,
  FILE_PROJECTION_PARENT,
  FILE_PROJECTION_CWD_COVER,
};
typedef struct {
  uint16_t offset, length;
  uint8_t kind;
  operand_shape_t shape;
} file_projection_slot_t;
typedef struct {
  const sg_effect_operand_model_t *model;
  file_projection_slot_t owners[SHELL_DEP_MAX_NODES];
  uint16_t used;
  char bytes[FILE_PROJECTION_BYTES];
} file_projection_cache_t;

_Static_assert(FILE_PROJECTION_BYTES <= UINT16_MAX &&
                   SG_EFFECT_MAX_PATH <= UINT16_MAX,
               "file projection span");

static SHELL_NONNULL(1, 2, 4, 5, 6, 7) file_projection_t
    memo_file_projection(const shell_dep_graph_t *g,
                         const sg_effect_operand_model_t *model, uint32_t owner,
                         operand_storage_t *storage, effect_file_key_t *key,
                         sg_error_t *error, command_subject_index_t *subjects,
                         file_projection_cache_t *cache) {
  if (!cache)
    return project_file_requirement(g, model, owner, storage, key, error,
                                    subjects);
  if (!cache->model || !equal_operand_model(cache->model, model)) {
    cache->model = model;
    cache->used = 0;
    for (uint32_t j = 0; j < g->node_count; ++j)
      cache->owners[j].kind = FILE_PROJECTION_UNTESTED;
  }
  file_projection_slot_t *slot = &cache->owners[owner];
  if (slot->kind == FILE_PROJECTION_OUTSIDE)
    return (file_projection_t){.outside = true};
  if (slot->kind != FILE_PROJECTION_UNTESTED) {
    bool covered = slot->kind == FILE_PROJECTION_CWD_COVER;
    bool unknown = slot->kind == FILE_PROJECTION_UNKNOWN || covered;
    return (file_projection_t){
        .path = cache->bytes + (unknown ? 0u : slot->offset),
        .length = unknown ? FILE_KEY_UNKNOWN : slot->length,
        .shape = slot->shape,
        .parent = slot->kind == FILE_PROJECTION_PARENT,
        .cwd_relative =
            covered ? (sg_effect_operand_bytes_t){cache->bytes + slot->offset,
                                                  slot->length}
                    : (sg_effect_operand_bytes_t){0}};
  }
  file_projection_t out =
      project_file_requirement(g, model, owner, storage, key, error, subjects);
  if (*error != SG_OK)
    return out;
  if (out.outside) {
    slot->kind = FILE_PROJECTION_OUTSIDE;
  } else if (out.length == FILE_KEY_UNKNOWN && !out.cwd_relative.length) {
    slot->shape = out.shape;
    slot->kind = FILE_PROJECTION_UNKNOWN;
  } else {
    bool covered = out.length == FILE_KEY_UNKNOWN;
    const char *data = covered ? out.cwd_relative.data : out.path;
    size_t length = covered ? out.cwd_relative.length : out.length;
    if (length <= (size_t)FILE_PROJECTION_BYTES - cache->used) {
      memcpy(cache->bytes + cache->used, data, length);
      *slot =
          (file_projection_slot_t){.offset = cache->used,
                                   .length = (uint16_t)length,
                                   .kind = covered ? FILE_PROJECTION_CWD_COVER
                                           : out.parent ? FILE_PROJECTION_PARENT
                                                        : FILE_PROJECTION_KNOWN,
                                   .shape = out.shape};
      cache->used += (uint16_t)length;
    }
  }
  return out;
}

/* Both paths are resolved lexical identities. Each root is borrowed
 * from the installed rule. A strict descendant has a nonempty subpath;
 * the root itself and similarly prefixed sibling trees do not count. */
static SHELL_NONNULL(2) sg_effect_operand_bytes_t
    file_operand_subpath(document_key_view_t file,
                         const sg_effect_clause_t *root) {
  size_t n = root->path_length;
  if (file.length <= n ||
      !path_in_lexical_tree(file.path, file.length, root->path, n))
    return (sg_effect_operand_bytes_t){0};
  size_t skip = n + (n != 1u);
  return (sg_effect_operand_bytes_t){file.path + skip, file.length - skip};
}

static SHELL_NONNULL(1, 2, 4) document_key_view_t
    file_projection_in_cwd(const shell_dep_graph_t *graph,
                           const file_projection_t *projected, uint32_t offset,
                           effect_file_key_t *key);

/* A selected path and its surviving descriptor may share the invocation
 * CWD only when the reached open census proves ownership. Otherwise the
 * invocation and original open directory covers remain independent. */
static SHELL_NONNULL(1, 2, 4, 5) fact_truth_t launch_file_matches_operand(
    const shell_dep_graph_t *graph, const shell_dep_cmd_t *cmd, uint16_t files,
    const file_projection_t *operand, document_key_context_t *keys,
    const sg_effect_clause_t *operand_root,
    const sg_effect_clause_t *binding_root, bool tree) {
  if (tree && (operand->parent || (operand->length == FILE_KEY_UNKNOWN &&
                                   !operand->cwd_relative.length)))
    return FACT_UNKNOWN;
  if (!files)
    return FACT_NO;
  if (files == UINT16_MAX || operand->parent ||
      (operand->length == FILE_KEY_UNKNOWN && !operand->cwd_relative.length))
    return FACT_UNKNOWN;
  effect_file_key_t requested_scratch[2];
  document_key_view_t requested[2] = {file_projection_in_cwd(
      graph, operand, cmd->cwd_offset, &requested_scratch[0])};
  unsigned lanes = operand->cwd_relative.length && cmd->cwd_alternate ? 2 : 1;
  if (lanes == 2)
    requested[1] = file_projection_in_cwd(
        graph, operand, cmd->cwd_alternate - 1u, &requested_scratch[1]);
  unsigned grades = 0;
  do {
    uint32_t document = (uint8_t)files - 1u;
    effect_file_key_t scratch[2];
    original_file_cover_t cover =
        original_file_cover(graph, document, keys, scratch);
    uint8_t opener = keys->setup_owners ? keys->setup_owners[document] : 0u;
    bool same_phase =
        lanes == 2 && opener && opener != UINT8_MAX &&
        &graph->nodes[opener - 1u].cmd == cmd &&
        original_cover_matches_launch(&cover, cmd, keys->setup_owners, document,
                                      opener - 1u);
    for (unsigned i = 0; i < lanes; ++i) {
      document_key_view_t wanted = requested[i];
      if (wanted.length == FILE_KEY_UNKNOWN || wanted.parent)
        return FACT_UNKNOWN;
      uint32_t cwd = i ? cmd->cwd_alternate - 1u : cmd->cwd_offset;
      sg_effect_operand_bytes_t subpath =
          operand_root
              ? file_operand_subpath(wanted, operand_root)
              : (sg_effect_operand_bytes_t){wanted.path, wanted.length};
      for (unsigned j = 0; j < cover.count; ++j) {
        if (same_phase && cover.cwd[j] != cwd)
          continue;
        document_key_view_t binding = cover.file[j];
        fact_truth_t truth;
        if (!tree && !subpath.length) {
          truth = FACT_NO;
        } else if (binding.length == FILE_KEY_UNKNOWN || binding.parent) {
          return FACT_UNKNOWN;
        } else if (tree) {
          if (!valid_path_components(wanted.path, wanted.length, true))
            return FACT_UNKNOWN;
          truth = file_tree_membership(binding.path, binding.length, false,
                                       wanted.path, wanted.length, false);
        } else {
          sg_effect_operand_bytes_t candidate =
              binding_root
                  ? file_operand_subpath(binding, binding_root)
                  : (sg_effect_operand_bytes_t){binding.path, binding.length};
          truth = subpath.length && candidate.length &&
                          equal_operand_bytes(candidate, subpath)
                      ? FACT_YES
                      : FACT_NO;
        }
        grades |= 1u << truth;
        if (grades & (grades - 1u))
          return FACT_UNKNOWN;
      }
    }
    files >>= 8;
  } while (files);
  return resolve_route_grades(grades);
}

/* One projection of requested path, original descriptor and open mode
 * serves both ordinary requirements and positive provenance role selection. */
static SHELL_NONNULL(1, 2, 3, 4, 5) fact_truth_t
    file_binding_operand_test(const shell_dep_graph_t *g,
                              const shell_dep_cmd_t *cmd,
                              const sg_effect_clause_t *c,
                              const file_projection_t *projected,
                              document_key_context_t *keys) {
  bool tree = c->kind == SG_EFFECT_COMMAND_DESCRIPTOR_FILE_IN_OPERAND_TREE;
  unsigned fd = tree ? c->workspace_descriptor
                : c->kind == SG_EFFECT_AUX_FD_FILE_IS_OPERAND
                    ? c->auxiliary_descriptor
                : c->kind == SG_EFFECT_COMMAND_OUTPUT_FILE_IS_OPERAND
                    ? c->output_descriptor
                    : 0u;
  uint16_t docs;
  if (!fd) {
    docs = launch_binding_documents(common_launch_input_document(cmd),
                                    whole_launch_stdin_pair(cmd));
  } else if (fd >= SHELL_DEP_LAUNCH_FD_FIRST) {
    const unsigned slot = fd - SHELL_DEP_LAUNCH_FD_FIRST;
    uint16_t file = cmd->launch_files[slot];
    sg_effect_clause_t auxiliary = {
        .auxiliary_open_modes = tree
                                    ? (uint8_t)c->workspace_auxiliary_open_modes
                                    : c->auxiliary_open_modes,
    };
    fact_truth_t selected = select_auxiliary_file(g, file, &auxiliary, slot);
    if (selected != FACT_YES)
      return selected;
    docs = launch_binding_documents(file, 0);
  } else {
    docs = launch_binding_documents(cmd->launch_output_files[fd - 1u],
                                    whole_launch_output_pair(cmd, fd - 1u));
  }
  fact_truth_t path = launch_file_matches_operand(g, cmd, docs, projected, keys,
                                                  NULL, NULL, tree);
  if (path != FACT_NO && fd && fd < SHELL_DEP_LAUNCH_FD_FIRST &&
      c->required_output_file_modes) {
    fact_truth_t mode = launch_routes_allowed(
        cmd->launch_output_modes[fd - 1u],
        (uint8_t)c->required_output_file_modes, SHELL_DEP_LAUNCH_WRITE_UNKNOWN);
    if (mode < path)
      path = mode;
  }
  return path;
}

static SHELL_NONNULL(1, 2, 4, 5, 6) fact_truth_t origin_operand_binding_scope(
    const shell_dep_graph_t *g, const sg_effect_clause_t *clause,
    uint32_t owner, operand_storage_t *storage, sg_error_t *error,
    command_subject_index_t *subjects, file_projection_cache_t *cache) {
  effect_file_key_t key;
  file_projection_t projected = memo_file_projection(
      g, clause->operand_model, owner, storage, &key, error, subjects, cache);
  if (projected.outside || projected.shape == SHAPE_EXCLUDED)
    return FACT_NO;
  const shell_dep_cmd_t *cmd = &g->nodes[owner].cmd;
  if (projected.shape != SHAPE_MATCHED || !direct_operand_owner(cmd))
    return FACT_UNKNOWN;
  return file_binding_operand_test(g, cmd, clause, &projected,
                                   subjects->document_keys);
}

static SHELL_NONNULL(1, 2, 4) document_key_view_t
    file_projection_in_cwd(const shell_dep_graph_t *graph,
                           const file_projection_t *projected, uint32_t offset,
                           effect_file_key_t *key) {
  if (!projected->cwd_relative.length)
    return (document_key_view_t){projected->path, projected->length,
                                 projected->parent};
  shell_dep_doc_t request = operand_file_document_at(
      projected->cwd_relative.data, (uint32_t)projected->cwd_relative.length,
      offset, true, true);
  key->length = FILE_KEY_UNREAD;
  resolve_file_key(graph, &request, key);
  return (document_key_view_t){key->bytes, key->length,
                               key->has_parent_component};
}

/* The selected lexical argument and its invocation CWD are correlated.
 * Preserve the pair through containment without promoting either candidate
 * to a single file identity or guessing about the actual filesystem. */
static SHELL_NONNULL(1, 2, 3) fact_truth_t
    operand_cwd_lane_test(const shell_dep_graph_t *graph,
                          const sg_effect_clause_t *clause,
                          const file_projection_t *projected, uint32_t offset) {
  effect_file_key_t key;
  document_key_view_t file =
      file_projection_in_cwd(graph, projected, offset, &key);
  if (clause->kind == SG_EFFECT_COMMAND_FILE_IN_CWD_TREE ||
      clause->kind == SG_EFFECT_COMMAND_CWD_IN_OPERAND_TREE) {
    if (file.length == FILE_KEY_UNKNOWN || file.parent)
      return FACT_UNKNOWN;
    const char *cwd = graph->cwd_buf.data + offset;
    size_t length = strlen(cwd);
    if (!valid_path_components(cwd, length, true))
      return FACT_UNKNOWN;
    if (clause->kind == SG_EFFECT_COMMAND_FILE_IN_CWD_TREE)
      return file_tree_membership(file.path, file.length, false, cwd, length,
                                  false);
    return valid_path_components(file.path, file.length, true)
               ? file_tree_membership(cwd, length, false, file.path,
                                      file.length, false)
               : FACT_UNKNOWN;
  }
  return test_file_identity(file.path, file.length, file.parent, clause);
}

static fact_truth_t file_requirement(const shell_dep_graph_t *g,
                                     const sg_effect_clause_t *c,
                                     uint32_t owner, operand_storage_t *storage,
                                     sg_error_t *error,
                                     command_subject_index_t *subjects,
                                     file_projection_cache_t *cache) {
  effect_file_key_t key;
  file_projection_t projected = memo_file_projection(
      g, c->operand_model, owner, storage, &key, error, subjects, cache);
  if (projected.outside)
    return FACT_NO;
  const shell_dep_node_t *node = &g->nodes[owner];
  fact_truth_t path;
  if (node->cmd.cwd_alternate && !origin_file_operand_scope_kind(c->kind)) {
    path = operand_cwd_lane_test(g, c, &projected, node->cmd.cwd_offset);
    if (path != FACT_UNKNOWN &&
        path != operand_cwd_lane_test(g, c, &projected,
                                      node->cmd.cwd_alternate - 1u))
      path = FACT_UNKNOWN;
  } else if (c->kind == SG_EFFECT_COMMAND_FILE_IN_CWD_TREE) {
    sg_effect_operand_bytes_t cwd = command_cwd_bytes(g, &node->cmd);
    path = cwd.data && valid_path_components(cwd.data, cwd.length, true)
               ? file_tree_membership(projected.path, projected.length,
                                      projected.parent, cwd.data, cwd.length,
                                      false)
               : FACT_UNKNOWN;
  } else if (c->kind == SG_EFFECT_COMMAND_CWD_IN_OPERAND_TREE) {
    sg_effect_operand_bytes_t cwd = command_cwd_bytes(g, &node->cmd);
    path = cwd.data && valid_path_components(cwd.data, cwd.length, true) &&
                   projected.length != FILE_KEY_UNKNOWN && !projected.parent &&
                   valid_path_components(projected.path, projected.length, true)
               ? file_tree_membership(cwd.data, cwd.length, false,
                                      projected.path, projected.length, false)
               : FACT_UNKNOWN;
  } else if (origin_file_operand_scope_kind(c->kind)) {
    path = file_binding_operand_test(g, &node->cmd, c, &projected,
                                     subjects->document_keys);
  } else {
    path = test_file_identity(projected.path, projected.length,
                              projected.parent, c);
  }
  if (path == FACT_YES)
    return FACT_NO;
  if (*error != SG_OK || !direct_operand_owner(&node->cmd))
    return FACT_UNKNOWN;
  fact_truth_t subject =
      modeled_operand_subject(node, c, projected.shape, error, subjects);
  if (subject == FACT_NO)
    return FACT_NO;
  return path == FACT_NO && subject == FACT_YES ? FACT_YES : FACT_UNKNOWN;
}

static fact_truth_t requirement_violation(fact_truth_t subject,
                                          fact_truth_t predicate) {
  if (subject == FACT_NO || predicate == FACT_YES)
    return FACT_NO;
  return subject == FACT_YES && predicate == FACT_NO ? FACT_YES : FACT_UNKNOWN;
}

static fact_truth_t
launch_requirement_violation(const shell_dep_graph_t *g,
                             const sg_effect_clause_t *c, uint32_t owner,
                             fact_truth_t predicate, sg_error_t *error,
                             command_subject_index_t *subjects) {
  if (predicate == FACT_YES)
    return FACT_NO;
  fact_truth_t subject =
      memoized_command_test(subjects, &g->nodes[owner], c->owner_policy, error);
  return requirement_violation(subject, predicate);
}

static fact_truth_t requirement_test(const shell_dep_graph_t *g,
                                     const sg_effect_clause_t *c,
                                     uint32_t owner, sg_error_t *error,
                                     command_subject_index_t *subjects) {
  return launch_requirement_violation(
      g, c, owner, property_test(g, c, owner, subjects->document_keys), error,
      subjects);
}

/* False dominates an unknown in a conjunction. */
static fact_truth_t clause_test(const shell_dep_graph_t *g,
                                const sg_effect_clause_t *c,
                                const effect_fact_t *fact,
                                effect_file_key_t *key, sg_error_t *error,
                                command_subject_index_t *subjects) {
  fact_truth_t result = FACT_YES;
  if (total_property(c->kind))
    result = property_test(g, c, fact->owner, subjects->document_keys);
  else if (file_kind(c->kind))
    result = cached_path_test(g, fact->document, c, key);
  if (fact->certainty < result)
    result = fact->certainty;
  if (result != FACT_NO && c->owner_policy) {
    fact_truth_t cond = shape_membership(c, fact->shape);
    if (cond == FACT_UNKNOWN)
      cond = memoized_command_test(subjects, &g->nodes[fact->owner],
                                   c->owner_policy, error);
    if (cond < result)
      result = cond;
  }
  if (result != FACT_NO && *error == SG_OK && c->peer_policy) {
    fact_truth_t cond = memoized_command_test(subjects, &g->nodes[fact->peer],
                                              c->peer_policy, error);
    if (cond < result)
      result = cond;
  }
  return result;
}

/* Enumeration is the initial plan strategy. Count visits independently of
 * Shellsplit's source-size budget so borrowed and source evaluation have
 * the same policy-plan limit. Check the limit before visiting any graph edge or
 * node candidate. */
#define SG_EFFECT_MAX_VISITS (UINT32_C(1) << 22)

static void consider(sg_effect_result_t *best, int *rank,
                     const sg_effect_step_t *step, fact_truth_t truth,
                     uint32_t first, uint32_t second, uint32_t first_owner,
                     uint32_t second_owner) {
  if (truth == FACT_NO ||
      (truth == FACT_UNKNOWN && step->rule.action == SG_EFFECT_DENY_IF))
    return;
  sg_verdict_t verdict =
      truth == FACT_UNKNOWN && step->rule.action == SG_EFFECT_RESTRICT_ON_MATCH
          ? SG_VERDICT_REVIEW
          : step->rule.outcome;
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
                               .second_edge = second,
                               .first_owner = first_owner,
                               .second_owner = second_owner};
}

typedef struct {
  uint32_t index, owner;
  fact_truth_t truth;
} scope_witness_t;

/* A scope join has no pairwise predicate except distinct occurrence. The
 * strongest two first-side witnesses suffice: only one can conflict with
 * any given second-side candidate. At most one pass over each domain. */
static sg_error_t eval_scope(const sg_effect_step_t *step,
                             const shell_dep_graph_t *graph, uint32_t *visits,
                             sg_effect_result_t *best, int *rank, bool *decided,
                             command_subject_index_t *subjects) {
  const sg_effect_clause_t *a = &step->rule.first, *b = &step->rule.second;
  bool a_node = node_kind(a->kind), b_node = node_kind(b->kind);
  uint32_t a_count = a_node ? graph->node_count : graph->edge_count;
  uint32_t b_count = b_node ? graph->node_count : graph->edge_count;
  scope_witness_t top = {0}, runner_up = {0};
  operand_storage_t storage;
  sg_error_t error = SG_OK;
  for (uint32_t i = 0; i < a_count; ++i) {
    if (++*visits > SG_EFFECT_MAX_VISITS)
      return SG_ERR_TRUNC;
    effect_fact_t fact;
    bool projected =
        project_clause(graph, i, a, &fact, &storage, &error, subjects);
    if (error != SG_OK)
      return error;
    if (!projected)
      continue;
    fact_truth_t truth = clause_test(graph, a, &fact, NULL, &error, subjects);
    if (error != SG_OK)
      return error;
    if (truth == FACT_UNKNOWN && step->rule.action == SG_EFFECT_DENY_IF)
      continue;
    scope_witness_t candidate = {i, fact.owner, truth};
    if (truth > top.truth) {
      runner_up = top;
      top = candidate;
    } else if (truth > runner_up.truth) {
      runner_up = candidate;
    }
    if (top.truth == FACT_YES &&
        (a_node != b_node || runner_up.truth == FACT_YES))
      break;
  }
  if (top.truth == FACT_NO)
    return SG_OK;
  for (uint32_t i = 0; i < b_count; ++i) {
    if (++*visits > SG_EFFECT_MAX_VISITS)
      return SG_ERR_TRUNC;
    scope_witness_t left =
        (a_node == b_node && top.index == i) ? runner_up : top;
    if (left.truth == FACT_NO)
      continue;
    effect_fact_t fact;
    bool projected =
        project_clause(graph, i, b, &fact, &storage, &error, subjects);
    if (error != SG_OK)
      return error;
    if (!projected)
      continue;
    fact_truth_t truth = clause_test(graph, b, &fact, NULL, &error, subjects);
    if (error != SG_OK)
      return error;
    if (left.truth < truth)
      truth = left.truth;
    consider(best, rank, step, truth, a_node ? UINT32_MAX : left.index,
             b_node ? UINT32_MAX : i, left.owner, fact.owner);
    if (truth == FACT_YES) {
      *decided = true;
      return SG_OK;
    }
  }
  return SG_OK;
}

typedef struct {
  sg_effect_operand_bytes_t name;
  union {
    shell_flow_env_index_t *presence;
    shell_flow_env_value_index_t *values;
  };
} env_inherited_entry_t;

typedef enum {
  SETTING_LITERAL,
  SETTING_SET,
  SETTING_PREFIX_SET,
  SETTING_DECIMAL,
} setting_test_kind_t;

typedef struct {
  union {
    sg_effect_operand_bytes_t bytes;
    struct {
      size_t low, high;
      sg_effect_operand_bytes_t units, unbounded;
      uint8_t maximum_fraction_digits;
    } decimal;
  };
  setting_test_kind_t kind;
} setting_test_t;

static SHELL_NONNULL(1) setting_test_t
    explicit_setting_test(const sg_effect_clause_t *clause) {
  if (clause->kind == SG_EFFECT_COMMAND_LAST_OPTION_DECIMAL_RANGE ||
      clause->kind == SG_EFFECT_COMMAND_HELPER_LAST_OPTION_DECIMAL_RANGE)
    return (setting_test_t){
        .kind = SETTING_DECIMAL,
        .decimal = {clause->minimum_decimal, clause->maximum_decimal,
                    clause->operand_model->decimal_units,
                    clause->operand_model->decimal_unbounded_values,
                    clause->operand_model->maximum_fraction_digits}};
  return (setting_test_t){
      .kind = (setting_set_kind(clause->kind) ||
               clause->kind == SG_EFFECT_COMMAND_HELPER_LAST_OPTION_IN_SET)
                  ? (clause->operand_model->setting_allowed_prefixes
                         ? SETTING_PREFIX_SET
                         : SETTING_SET)
                  : SETTING_LITERAL,
      .bytes = {clause->setting_value, clause->setting_value_length}};
}

static bool same_setting_test(setting_test_t left, setting_test_t right) {
  if (left.kind != right.kind)
    return false;
  return left.kind == SETTING_DECIMAL
             ? left.decimal.low == right.decimal.low &&
                   left.decimal.high == right.decimal.high &&
                   left.decimal.maximum_fraction_digits ==
                       right.decimal.maximum_fraction_digits &&
                   equal_operand_bytes(left.decimal.units,
                                       right.decimal.units) &&
                   equal_operand_bytes(left.decimal.unbounded,
                                       right.decimal.unbounded)
             : equal_operand_bytes(left.bytes, right.bytes);
}

typedef struct {
  sg_effect_operand_bytes_t names[ENV_PREFIX_WIDTH];
  size_t count;
  const shell_dep_doc_t *latest[ENV_PREFIX_WIDTH][SHELL_DEP_MAX_NODES];
  /* Zero: untested. 1..count: selected row. UINT8_MAX: unknown. */
  uint8_t effective[2][SHELL_DEP_MAX_NODES];
  /* Three bits per row, one-based indices. A zero order compares raw
   * explicit values; it never reuses a precedence winner. */
  uint16_t pipe_orders[2];
  sg_effect_operand_bytes_t pipe_compatibility_spec;
  union {
    pipe_env_value_t pipe_classes[PIPE_ENV_VALUE_LIMIT];
    pipe_env_pair_t pipe_pairs[PIPE_ENV_PAIR_LIMIT];
  };
  uint8_t pipe_compatibility_count;
  bool directed_pipe_compatibility;
  /* Zero means untested; otherwise stores fact_truth_t plus one. */
  uint8_t agreement[SHELL_DEP_MAX_EDGES];
  bool agreement_ready;
  /* An active profile can share the last expected comparison across rules.
   * Zero is untested; otherwise stores fact_truth_t plus one. */
  setting_test_t expected_profile;
  bool profile_keeps_empty, profile_test_ready;
  uint8_t profile_fallback_grade; /* fact_truth_t */
  uint8_t profile_comparison[SHELL_DEP_MAX_NODES];
  /* Names borrow installed clause bytes. These exact graph facts only
   * live for one evaluation and are independent of prefix profile order. */
  env_inherited_entry_t inherited[ENV_PREFIX_WIDTH];
  /* Evaluation wrapper owns the optional typed slab. Local-only or
   * irrelevant selectors do not acquire an inherited row. */
  void **inherited_storage;
  const env_inherited_entry_t *active_inherited[ENV_PREFIX_WIDTH];
  bool exact_environment;
  bool presence_ready;
  uint8_t cache_width, cold_profile_names, inherited_lru[ENV_PREFIX_WIDTH];
  shell_flow_owner_set_t presence;
} env_prefix_index_t;

/* Reconstruct the compiled name spans without inspecting their bytes.
 * Return the end of the last name, not a trailing delimiter. */
static SHELL_NONNULL(1, 2, 3) const char *compiled_env_profile(
    const sg_effect_step_t *step, const char *part,
    sg_effect_operand_bytes_t names[ENV_PREFIX_WIDTH]) {
  size_t count = step->env_profile_count & 0x0fu;
  for (size_t j = 0; j < count; ++j) {
    size_t length = step->env_profile_lengths[j];
    names[j] = (sg_effect_operand_bytes_t){part, length};
    part += length;
    if (j + 1u < count)
      ++part;
  }
  return part;
}

/* A single graph census collects the rightmost explicit assignment per
 * requested name and owner. Preserve the logical cost on a warm cache. */
static SHELL_NONNULL(1, 2, 4, 5) sg_error_t
    index_env_profile(const shell_dep_graph_t *graph,
                      const sg_effect_operand_bytes_t *names, size_t count,
                      env_prefix_index_t *index, uint32_t *visits) {
  /* Each edge can require one comparison per declared profile name.
   * The same logical charge applies when the projection is already warm. */
  uint32_t charge = (uint32_t)(graph->edge_count * count);
  if (charge > SG_EFFECT_MAX_VISITS - *visits)
    return SG_ERR_TRUNC;
  *visits += charge;
  if (index->count && index->count == count) {
    size_t same = 0;
    for (; same < count; ++same)
      if (index->names[same].length != names[same].length ||
          memcmp(index->names[same].data, names[same].data, names[same].length))
        break;
    if (same == count)
      return SG_OK;
  }
  for (size_t j = 0; j < count; ++j)
    memset(index->latest[j], 0, graph->node_count * sizeof(*index->latest[j]));
  for (uint32_t i = 0; i < graph->edge_count; ++i) {
    const shell_dep_edge_t *edge = &graph->edges[i];
    if (edge->type != SHELL_EDGE_ENV ||
        edge->flags != SHELL_DEP_EDGE_FLAG_ENV_PREFIX)
      continue;
    const shell_dep_doc_t *doc = &graph->nodes[edge->from].doc;
    for (size_t j = 0; j < count; ++j) {
      const shell_dep_doc_t *old = index->latest[j][edge->to];
      /* Use physical source order, not graph edge order. */
      if (prefix_name_matches(doc, names[j].data, names[j].length)) {
        if (!old || (uintptr_t)doc->name > (uintptr_t)old->name)
          index->latest[j][edge->to] = doc;
        break;
      }
    }
  }
  memcpy(index->names, names, count * sizeof(*names));
  index->count = count;
  index->pipe_orders[0] = index->pipe_orders[1] = 0;
  index->pipe_compatibility_spec = (sg_effect_operand_bytes_t){0};
  index->pipe_compatibility_count = 0;
  index->directed_pipe_compatibility = false;
  memset(index->active_inherited, 0, sizeof index->active_inherited);
  index->profile_test_ready = false;
  index->presence_ready = false;
  index->agreement_ready = false;
  index->expected_profile = (setting_test_t){0};
  return SG_OK;
}

static SHELL_NONNULL(1, 2, 4, 5) sg_error_t
    index_env_prefixes(const shell_dep_graph_t *graph, const char *name,
                       size_t length, env_prefix_index_t *index,
                       uint32_t *visits) {
  sg_effect_operand_bytes_t one = {name, length};
  return index_env_profile(graph, &one, 1, index, visits);
}

/* A NULL document means the command has no explicit setting for this name. */
static SHELL_NONNULL(2) fact_truth_t
    literal_prefix_test(const shell_dep_doc_t *doc, const char *value,
                        size_t length) {
  char actual[SG_EFFECT_MAX_OPERAND_TEXT];
  size_t written;
  if (!doc || !shell_dep_doc_write_literal_prefix(doc, actual, sizeof(actual),
                                                  &written))
    return FACT_UNKNOWN;
  return written == length && !memcmp(actual, value, length) ? FACT_YES
                                                             : FACT_NO;
}

_Static_assert(SHELL_DEP_MAX_NODES < SHELL_FLOW_NO_OWNER,
               "effect owner bounds must not collide with the cursor sentinel");

#define EFFECT_OWNER_END UINT32_MAX
#define EFFECT_OWNER_LIMIT (UINT32_MAX - 1u)

/* Enumerate the modeled owners in depgraph order. Charge skipped nodes and
 * the exhausted suffix as before, but without one branch per skipped node.
 * A NULL index retains every occurrence and charges one node at a time. */
static SHELL_NONNULL(3, 4) uint32_t
    charge_effect_owner(uint32_t owner, uint32_t node_count, uint32_t *next,
                        uint32_t *visits) {
  if (owner == SHELL_FLOW_NO_OWNER)
    owner = node_count;
  uint32_t end = owner + (owner < node_count);
  uint32_t charge = end - *next;
  if (charge > SG_EFFECT_MAX_VISITS - *visits)
    return EFFECT_OWNER_LIMIT;
  *visits += charge;
  *next = end;
  return owner == node_count ? EFFECT_OWNER_END : owner;
}

static SHELL_NONNULL(3, 4) uint32_t
    next_effect_owner(const shell_flow_command_index_t *index,
                      uint32_t node_count, uint32_t *next, uint32_t *visits) {
  if (*next == node_count)
    return EFFECT_OWNER_END;
  uint32_t owner =
      index ? shell_flow_command_next_invoked(index, (uint8_t)*next) : *next;
  return charge_effect_owner(owner, node_count, next, visits);
}

/* Derived only from the reached phase projection. A zero intersection
 * rules out a proof regardless of path or command selector. The setup
 * union may include phases without an output open, which only admits
 * extra candidates to the existing edge census. */
static SHELL_NONNULL(1, 2, 4) shell_flow_umask_bits_t
    umask_union(const shell_flow_graph_t *flow, const uint16_t *points,
                uint16_t count, const shell_flow_umask_bits_t *owners) {
  shell_flow_umask_bits_t any = {0};
  for (uint16_t j = 0; j < count; ++j) {
    shell_flow_umask_bits_t observed = owners[flow->points[points[j]].owner];
    any.set |= observed.set;
    any.clear |= observed.clear;
  }
  return any;
}

static SHELL_NONNULL(2) bool umask_conflicts(shell_flow_umask_bits_t bits,
                                             const sg_effect_clause_t *clause) {
  return (bits.clear & clause->required_umask) ||
         (bits.set & clause->forbidden_umask);
}

static SHELL_NONNULL(2) bool umask_exact_conflicts(
    uint16_t encoded, const sg_effect_clause_t *clause) {
  unsigned mask = encoded - 1u;
  return (clause->required_umask & ~mask) || (clause->forbidden_umask & mask);
}

static SHELL_NONNULL(2) bool umask_proved_conflict(
    shell_flow_umask_bits_t bits, const sg_effect_clause_t *clause,
    shell_flow_umask_cover_t cover) {
  return umask_conflicts(bits, clause) ||
         (cover.first && umask_exact_conflicts(cover.first, clause) &&
          (!cover.second || umask_exact_conflicts(cover.second, clause)));
}

static SHELL_NONNULL(2) bool umask_can_contribute(
    shell_flow_umask_bits_t bits, const sg_effect_clause_t *clause,
    shell_flow_umask_cover_t cover, bool proof_only) {
  return proof_only
             ? umask_proved_conflict(bits, clause, cover)
             : (bits.set & clause->required_umask) != clause->required_umask ||
                   (bits.clear & clause->forbidden_umask) !=
                       clause->forbidden_umask;
}

static SHELL_NONNULL(2) fact_truth_t
    umask_violation(shell_flow_umask_bits_t bits,
                    const sg_effect_clause_t *clause,
                    shell_flow_umask_cover_t cover, fact_truth_t subject) {
  return subject == FACT_YES && umask_proved_conflict(bits, clause, cover)
             ? FACT_YES
             : FACT_UNKNOWN;
}

typedef struct {
  /* Output setup candidates retain graph order at the low end. Input
   * setups follow when requested; remaining outputs grow from the high
   * end. Directions cannot share edge IDs even for one read-write open. */
  uint16_t edges[SHELL_DEP_MAX_EDGES], count, other_count, input_count;
  bool ready, input_ready;
  bool input_proved;
  const sg_effect_clause_t *scope;
  document_key_context_t *keys;
  uint8_t path_truth[SHELL_DEP_MAX_NODES];
  uint8_t phase_truth[SHELL_DEP_MAX_EDGES];
  /* Zero means a missing witness, 255 conflicting setup owners. */
  uint8_t original_owner[SHELL_DEP_MAX_NODES];
  /* Zero means no eligible witness of the indicated class can be proved. */
  uint8_t proved_classes, scope_proved_classes;
  bool scope_proof_ready;
} setup_open_index_t;

enum { OPEN_CLASS_ANY = 1u, OPEN_CLASS_NONAPPEND = 2u };

_Static_assert(SHELL_DEP_MAX_NODES <= UINT8_MAX &&
                   SHELL_DEP_MAX_EDGES <= UINT16_MAX,
               "file output census widths");

static SHELL_NONNULL(1) void setup_open_note_owner(setup_open_index_t *index,
                                                   uint32_t document,
                                                   uint32_t owner) {
  uint8_t *current = &index->original_owner[document];
  uint8_t candidate = (uint8_t)(owner + 1u);
  *current = !*current || *current == candidate ? candidate : UINT8_MAX;
}

/* Setup and freshness consumers share one demand-driven file census.
 * FACT_YES means an explicit output open belongs to a reached setup,
 * not that the open succeeds. Byte routes excluded from setup remain
 * available to the separate freshness projection. */
static SHELL_NONNULL(1, 3) void index_setup_opens(
    const shell_dep_graph_t *graph, const shell_flow_command_index_t *phases,
    setup_open_index_t *index) {
  if (index->ready)
    return;
  index->count = index->other_count = 0;
  index->proved_classes = 0;
  for (uint32_t i = 0; i < graph->edge_count; ++i) {
    const shell_dep_edge_t *edge = &graph->edges[i];
    effect_fact_t fact;
    if (!project(graph, i, SG_EFFECT_FILE_OUTPUT, &fact))
      continue;
    uint8_t phase =
        phases ? phases->setup_status[edge->from] : SHELL_FLOW_SETUP_UNMODELED;
    if ((edge->type != SHELL_EDGE_FD_OPEN && graph->output_opens_captured) ||
        phase == SHELL_FLOW_SETUP_UNREACHED) {
      index->edges[SHELL_DEP_MAX_EDGES - 1u - index->other_count++] =
          (uint16_t)i;
      continue;
    }
    uint16_t slot = index->count++;
    index->edges[slot] = (uint16_t)i;
    bool proved =
        phase == SHELL_FLOW_SETUP_REACHED && edge->type == SHELL_EDGE_FD_OPEN;
    index->phase_truth[slot] = proved ? FACT_YES : FACT_UNKNOWN;
    if (proved) {
      setup_open_note_owner(index, edge->to, edge->from);
      index->proved_classes |=
          OPEN_CLASS_ANY |
          (output_edge_appends(edge) ? 0u : OPEN_CLASS_NONAPPEND);
    }
  }
  index->ready = true;
}

/* Index is populated; slot is below the sum of both disjoint counts.
 * Use this only for set projections that do not require global edge order. */
static inline SHELL_NONNULL(1) uint16_t
    indexed_file_output(const setup_open_index_t *index, uint16_t slot) {
  return index->edges[slot < index->count
                          ? slot
                          : SHELL_DEP_MAX_EDGES - 1u - (slot - index->count)];
}

static SHELL_NONNULL(1) bool open_scope_uses_cwd(
    const sg_effect_clause_t *clause) {
  return clause->kind == SG_EFFECT_PATHNAME_OPEN_BUDGET_IN_CWD_TREE ||
         clause->setup_path_at_open_cwd;
}

/* Keep one lexical path's occurrence truth. The same document bytes
 * in another recorded CWD are not substituted for this occurrence. */
static SHELL_NONNULL(1, 2) void prepare_open_scope(
    setup_open_index_t *index, const sg_effect_clause_t *clause) {
  if (index->scope && index->scope->path_length == clause->path_length &&
      scope_path_match(index->scope) == scope_path_match(clause) &&
      open_scope_uses_cwd(index->scope) == open_scope_uses_cwd(clause) &&
      (index->scope->path == clause->path ||
       (index->scope->path && clause->path &&
        !memcmp(index->scope->path, clause->path, clause->path_length))))
    return;
  index->scope = clause;
  index->scope_proof_ready = false;
  memset(index->path_truth, 0, sizeof index->path_truth);
}

/* Instantiate a relative lexical scope without requiring the cwd or root
 * to exist on disk. Dot and the omitted suffix denote the cwd itself. */
static SHELL_NONNULL(2, 3, 4) bool relative_open_selector(
    sg_effect_operand_bytes_t cwd, const sg_effect_clause_t *selector,
    char root[SG_EFFECT_MAX_PATH + 1u], sg_effect_clause_t *absolute) {
  if (!cwd.data || !valid_path_components(cwd.data, cwd.length, true))
    return false;
  *absolute = *selector;
  if (!selector->path ||
      (selector->path_length == 1u && selector->path[0] == '.')) {
    absolute->path = cwd.data;
    absolute->path_length = cwd.length;
    return true;
  }
  size_t slash = cwd.length != 1u;
  size_t length = cwd.length + slash + selector->path_length;
  if (length > SG_EFFECT_MAX_PATH)
    return false;
  memcpy(root, cwd.data, cwd.length);
  if (slash)
    root[cwd.length] = '/';
  memcpy(root + cwd.length + slash, selector->path, selector->path_length);
  absolute->path = root;
  absolute->path_length = length;
  return true;
}

/* The document owns the original open's CWD. Do not rebase a shell
 * redirect using any later descriptor handoff or command-local path. */
static SHELL_NONNULL(1, 2, 4) fact_truth_t
    test_setup_relative_scope(const shell_dep_graph_t *graph,
                              const shell_dep_doc_t *doc,
                              document_key_view_t file,
                              const sg_effect_clause_t *selector) {
  if (!doc->cwd_known || !doc->cwd_absolute || file.parent ||
      file.length == FILE_KEY_UNKNOWN)
    return FACT_UNKNOWN;
  const char *cwd = graph->cwd_buf.data + doc->cwd_offset;
  size_t cwd_length = strlen(cwd);
  sg_effect_path_match_t mode = scope_path_match(selector);
  if (selector->path && lexical_tree_union_mode(mode)) {
    if (!valid_path_components(cwd, cwd_length, true))
      return FACT_UNKNOWN;
    sg_effect_operand_bytes_t roots[EFFECT_PATH_ROOT_LIMIT];
    size_t count =
        read_framed_path_roots(selector->path, selector->path_length, roots);
    return relative_root_union_test(
        file, (sg_effect_operand_bytes_t){cwd, cwd_length}, roots, count,
        mode == SG_EFFECT_PATH_OUTSIDE_TREES);
  }
  sg_effect_clause_t absolute;
  char root[SG_EFFECT_MAX_PATH + 1u];
  return relative_open_selector((sg_effect_operand_bytes_t){cwd, strlen(cwd)},
                                selector, root, &absolute)
             ? test_file_identity(file.path, file.length, false, &absolute)
             : FACT_UNKNOWN;
}

/* A document stores one immutable lexical identity even when a read-write
 * open has edges in both directions. */
static SHELL_NONNULL(1, 2, 3) fact_truth_t
    cached_open_document(const shell_dep_graph_t *graph,
                         setup_open_index_t *index,
                         const sg_effect_clause_t *clause, uint32_t document,
                         effect_file_key_t *key) {
  bool at_open_cwd = open_scope_uses_cwd(clause);
  if (!clause->path && !at_open_cwd)
    return FACT_YES;
  if (!index->path_truth[document] || key) {
    effect_file_key_t scratch;
    document_key_view_t view =
        retained_document_key(graph, document, index->keys, &scratch);
    if (key) {
      key->length = view.length;
      key->has_parent_component = view.parent;
      if (view.length != FILE_KEY_UNKNOWN)
        memcpy(key->bytes, view.path, view.length);
    }
    if (!index->path_truth[document]) {
      const shell_dep_doc_t *doc = &graph->nodes[document].doc;
      fact_truth_t truth =
          doc->cwd_alternate && (at_open_cwd || view.length == FILE_KEY_UNKNOWN)
              ? test_file_cwd_cover(graph, doc, clause, at_open_cwd)
          : at_open_cwd
              ? test_setup_relative_scope(graph, doc, view, clause)
              : test_file_identity(view.path, view.length, view.parent, clause);
      index->path_truth[document] = 1u + truth;
    }
  }
  return (fact_truth_t)(index->path_truth[document] - 1u);
}

static inline SHELL_NONNULL(1, 2, 3) fact_truth_t
    cached_open_scope_key(const shell_dep_graph_t *graph,
                          setup_open_index_t *index,
                          const sg_effect_clause_t *clause, uint16_t slot,
                          effect_file_key_t *key) {
  uint16_t edge = indexed_file_output(index, slot);
  return cached_open_document(graph, index, clause, graph->edges[edge].to, key);
}

static inline SHELL_NONNULL(1, 2, 3) fact_truth_t
    cached_open_scope(const shell_dep_graph_t *graph, setup_open_index_t *index,
                      const sg_effect_clause_t *clause, uint16_t slot) {
  return cached_open_scope_key(graph, index, clause, slot, NULL);
}

/* Scope proof is derived from the same cached path and phase facts.
 * Exclude unknown paths only for the proof grade. Model owner policies
 * are intentionally not part of this cheap prefilter. */
static SHELL_NONNULL(1, 2, 3) uint8_t
    scope_open_classes(const shell_dep_graph_t *graph,
                       setup_open_index_t *index,
                       const sg_effect_clause_t *clause) {
  if (!index->scope_proof_ready) {
    uint8_t classes = 0;
    for (uint16_t j = 0; j < index->count; ++j) {
      if (index->phase_truth[j] != FACT_YES ||
          cached_open_scope(graph, index, clause, j) != FACT_YES)
        continue;
      classes |= OPEN_CLASS_ANY;
      if (!output_edge_appends(&graph->edges[index->edges[j]])) {
        classes |= OPEN_CLASS_NONAPPEND;
        break;
      }
    }
    index->scope_proved_classes = classes;
    index->scope_proof_ready = true;
  }
  return index->scope_proved_classes;
}

static SHELL_NONNULL(1, 2, 3, 4, 5, 6, 7) fact_truth_t
    output_input_join(const shell_dep_graph_t *graph,
                      const sg_effect_rule_t *rule,
                      const shell_dep_edge_t *edge, effect_file_key_t *open_key,
                      command_subject_index_t *subjects, uint32_t *visits,
                      sg_error_t *error);

/* A projected input open can be unreachable, covered, or unmodeled.
 * Both recognition and precedence use exactly this interpretation. */
static SHELL_NONNULL(1, 4) bool project_input_open_phase(
    const shell_dep_graph_t *graph, uint32_t edge,
    const shell_flow_command_index_t *phases, effect_fact_t *fact) {
  if (!project(graph, edge, SG_EFFECT_INPUT_OPEN, fact))
    return false;
  uint8_t phase =
      phases ? phases->setup_status[fact->owner] : SHELL_FLOW_SETUP_UNMODELED;
  if (phase == SHELL_FLOW_SETUP_UNREACHED)
    return false;
  fact->certainty = phase == SHELL_FLOW_SETUP_REACHED ? FACT_YES : FACT_UNKNOWN;
  return true;
}

/* Input roles share one sparse projection, built only if used. Output
 * entries occupy disjoint edges and keep their original ordering. */
static SHELL_NONNULL(1, 3) void index_input_opens(
    const shell_dep_graph_t *graph, const shell_flow_command_index_t *phases,
    setup_open_index_t *index) {
  if (index->input_ready)
    return;
  index_setup_opens(graph, phases, index);
  index->input_count = 0;
  index->input_proved = false;
  for (uint32_t i = 0; i < graph->edge_count; ++i) {
    effect_fact_t fact;
    if (!project_input_open_phase(graph, i, phases, &fact))
      continue;
    uint16_t slot = index->count + index->input_count++;
    index->edges[slot] = (uint16_t)i;
    index->phase_truth[slot] = (uint8_t)fact.certainty;
    index->input_proved |= fact.certainty == FACT_YES;
    if (fact.certainty == FACT_YES) {
      const shell_dep_edge_t *edge = &graph->edges[i];
      setup_open_note_owner(index, edge->from, edge->to);
    }
  }
  index->input_ready = true;
}

/* A requested original mode can be proved absent, present, or unavailable
 * in the retained document. Zero imposes no mode constraint. */
static fact_truth_t original_open_mode_grade(uint8_t mode, uint16_t selected) {
  return !selected                          ? FACT_YES
         : mode == SHELL_DEP_PATH_OPEN_NONE ? FACT_UNKNOWN
         : (selected & (1u << mode))        ? FACT_YES
                                            : FACT_NO;
}

/* Use the same reached setup census and lexical document projection
 * as the output side. No invocation or successful-open inference. */
static SHELL_NONNULL(1, 2, 4, 5, 6, 7, 8, 9) sg_error_t
    eval_input_open(const sg_effect_step_t *step,
                    const shell_dep_graph_t *graph,
                    const shell_flow_command_index_t *phases,
                    setup_open_index_t *opens,
                    command_subject_index_t *subjects, uint32_t *visits,
                    sg_effect_result_t *best, int *rank, bool *decided) {
  const sg_effect_clause_t *clause = &step->rule.first;
  bool proof_only = step->rule.action == SG_EFFECT_DENY_IF;
  if (!graph->input_opens_captured) {
    if (!proof_only)
      consider(best, rank, step, FACT_UNKNOWN, UINT32_MAX, UINT32_MAX,
               UINT32_MAX, UINT32_MAX);
    return SG_OK;
  }
  if (proof_only && !phases)
    return SG_OK;
  if (graph->edge_count > SG_EFFECT_MAX_VISITS - *visits)
    return SG_ERR_TRUNC;
  *visits += graph->edge_count;
  index_input_opens(graph, phases, opens);
  if (proof_only && !opens->input_proved)
    return SG_OK;
  if (clause->path)
    prepare_open_scope(opens, clause);
  for (uint16_t j = 0; j < opens->input_count; ++j) {
    uint16_t slot = opens->count + j;
    fact_truth_t phase = (fact_truth_t)opens->phase_truth[slot];
    if (proof_only && phase != FACT_YES)
      continue;
    uint16_t i = opens->edges[slot];
    const shell_dep_edge_t *edge = &graph->edges[i];
    fact_truth_t truth =
        cached_open_document(graph, opens, clause, edge->from, NULL);
    fact_truth_t mode = original_open_mode_grade(
        graph->nodes[edge->from].doc.path_open_mode, clause->path_open_modes);
    if (mode < truth)
      truth = mode;
    if (phase < truth)
      truth = phase;
    if (truth == FACT_NO || (proof_only && truth != FACT_YES))
      continue;
    sg_error_t error = SG_OK;
    fact_truth_t subject = memoized_command_test(
        subjects, &graph->nodes[edge->to], clause->owner_policy, &error);
    if (error != SG_OK)
      return error;
    if (subject < truth)
      truth = subject;
    consider(best, rank, step, truth, i, UINT32_MAX, edge->to, UINT32_MAX);
    if (truth == FACT_YES) {
      *decided = true;
      return SG_OK;
    }
  }
  return SG_OK;
}

/* A known append/read-write open cannot witness truncation. Older
 * unclassified nonappend captures only establish a possible truncation. */
static SHELL_NONNULL(1, 2) fact_truth_t
    output_truncation(const shell_dep_graph_t *graph,
                      const shell_dep_edge_t *edge) {
  uint8_t mode = graph->nodes[edge->to].doc.path_open_mode;
  return mode == SHELL_DEP_PATH_OPEN_TRUNCATE ? FACT_YES
         : mode == SHELL_DEP_PATH_OPEN_NONE && !output_edge_appends(edge)
             ? FACT_UNKNOWN
             : FACT_NO;
}

/* A setup point and an explicit open are joint evidence. The conditional
 * finding is about that modeled setup, not guaranteed kernel execution. */
static SHELL_NONNULL(1, 2, 4, 5, 6, 7, 8, 9) sg_error_t
    eval_output_open(const sg_effect_step_t *step,
                     const shell_dep_graph_t *graph,
                     const shell_flow_command_index_t *phases,
                     setup_open_index_t *opens,
                     command_subject_index_t *subjects, uint32_t *visits,
                     sg_effect_result_t *best, int *rank, bool *decided) {
  const sg_effect_clause_t *clause = &step->rule.first;
  if (graph->edge_count > SG_EFFECT_MAX_VISITS - *visits)
    return SG_ERR_TRUNC;
  *visits += graph->edge_count;
  bool proof_only = step->rule.action == SG_EFFECT_DENY_IF;
  bool truncate = clause->kind == SG_EFFECT_OUTPUT_OPEN_TRUNCATE;
  if ((truncate || clause->path_open_modes) && !graph->output_opens_captured) {
    if (!proof_only)
      consider(best, rank, step, FACT_UNKNOWN, UINT32_MAX, UINT32_MAX,
               UINT32_MAX, UINT32_MAX);
    return SG_OK;
  }
  if (proof_only && (!phases || !graph->output_opens_captured))
    return SG_OK;
  index_setup_opens(graph, phases, opens);
  bool nonappend = clause->kind == SG_EFFECT_OUTPUT_OPEN_NONAPPEND;
  unsigned classes = nonappend ? OPEN_CLASS_NONAPPEND : OPEN_CLASS_ANY;
  if (proof_only && !(opens->proved_classes & classes))
    return SG_OK;
  if (clause->path) {
    prepare_open_scope(opens, clause);
    if (proof_only && !(scope_open_classes(graph, opens, clause) & classes))
      return SG_OK;
  }
  uint8_t seen[SHELL_DEP_MAX_NODES];
  if (truncate)
    memset(seen, 0, graph->node_count);
  for (uint16_t j = 0; j < opens->count; ++j) {
    uint16_t i = opens->edges[j];
    const shell_dep_edge_t *edge = &graph->edges[i];
    if (nonappend && output_edge_appends(edge))
      continue;
    fact_truth_t phase = (fact_truth_t)opens->phase_truth[j];
    if (truncate) {
      if (seen[edge->to])
        continue;
      seen[edge->to] = 1;
      fact_truth_t truncation = output_truncation(graph, edge);
      if (truncation == FACT_NO)
        continue;
      if (truncation < phase)
        phase = truncation;
    }
    effect_file_key_t open_key;
    open_key.length = FILE_KEY_UNREAD;
    fact_truth_t truth = cached_open_scope_key(
        graph, opens, clause, j, step->rule.join ? &open_key : NULL);
    fact_truth_t mode = original_open_mode_grade(
        graph->nodes[edge->to].doc.path_open_mode, clause->path_open_modes);
    if (mode < truth)
      truth = mode;
    if (phase < truth)
      truth = phase;
    if (truth == FACT_NO || (truth == FACT_UNKNOWN && proof_only))
      continue;
    if (clause->owner_policy) {
      sg_error_t error = SG_OK;
      fact_truth_t subject = memoized_command_test(
          subjects, &graph->nodes[edge->from], clause->owner_policy, &error);
      if (error != SG_OK)
        return error;
      if (subject < truth)
        truth = subject;
    }
    uint32_t second = UINT32_MAX;
    if (step->rule.join && truth != FACT_NO &&
        (!proof_only || truth == FACT_YES)) {
      sg_error_t error = SG_OK;
      fact_truth_t input = output_input_join(
          graph, &step->rule, edge, &open_key, subjects, visits, &error);
      if (error != SG_OK)
        return error;
      if (input < truth)
        truth = input;
      second = edge->from;
    }
    consider(best, rank, step, truth, i, UINT32_MAX, edge->from, second);
    if (truth == FACT_YES) {
      *decided = true;
      return SG_OK;
    }
  }
  return SG_OK;
}

/* An unavailable original open mode is a possible selected open, never
 * a proof of either inclusion or exclusion under a mode filter. */
static SHELL_NONNULL(1, 2, 3) fact_truth_t
    setup_attribute_scope(const shell_dep_graph_t *graph,
                          setup_open_index_t *opens,
                          const sg_effect_clause_t *clause, uint16_t slot) {
  uint16_t mask = clause->setup_path_open_modes;
  bool read = slot >= opens->count;
  const shell_dep_edge_t *edge = &graph->edges[opens->edges[slot]];
  uint32_t doc = read ? edge->from : edge->to;
  uint8_t mode = graph->nodes[doc].doc.path_open_mode;
  if (mask && mode != SHELL_DEP_PATH_OPEN_NONE && !(mask & (1u << mode)))
    return FACT_NO;
  fact_truth_t path = cached_open_document(graph, opens, clause, doc, NULL);
  return path == FACT_YES && mask && mode == SHELL_DEP_PATH_OPEN_NONE
             ? FACT_UNKNOWN
             : path;
}

static SHELL_NONNULL(1, 2, 6, 7, 8, 9, 10, 11) sg_error_t
    eval_required_setup_umask(const sg_effect_step_t *step,
                              const shell_dep_graph_t *graph,
                              const shell_flow_command_index_t *phases,
                              const shell_flow_umask_setup_index_t *umask,
                              const shell_flow_umask_cover_t *covers,
                              setup_open_index_t *opens,
                              command_subject_index_t *subjects,
                              uint32_t *visits, sg_effect_result_t *best,
                              int *rank, bool *decided) {
  const sg_effect_clause_t *clause = &step->rule.first;
  bool proof_only = step->rule.action == SG_EFFECT_DENY_IF;
  sg_error_t error = SG_OK;
  if (graph->edge_count > SG_EFFECT_MAX_VISITS - *visits)
    return SG_ERR_TRUNC;
  *visits += graph->edge_count;
  index_setup_opens(graph, phases, opens);
  if (clause->path)
    prepare_open_scope(opens, clause);
  for (uint16_t j = 0; j < opens->count; ++j) {
    uint16_t i = opens->edges[j];
    const shell_dep_edge_t *edge = &graph->edges[i];

    shell_flow_umask_bits_t bits = opens->phase_truth[j] == FACT_YES
                                       ? umask->setup[edge->from]
                                       : (shell_flow_umask_bits_t){0};
    shell_flow_umask_cover_t cover = covers && opens->phase_truth[j] == FACT_YES
                                         ? covers[edge->from]
                                         : (shell_flow_umask_cover_t){0};
    if (!umask_can_contribute(bits, clause, cover, proof_only))
      continue;
    fact_truth_t target = setup_attribute_scope(graph, opens, clause, j);
    if (target == FACT_NO)
      continue;
    fact_truth_t subject =
        !clause->owner_policy
            ? FACT_YES
            : memoized_command_test(subjects, &graph->nodes[edge->from],
                                    clause->owner_policy, &error);
    if (error != SG_OK)
      return error;
    if (subject == FACT_NO)
      continue;
    if (target < subject)
      subject = target;
    fact_truth_t violation = umask_violation(bits, clause, cover, subject);
    consider(best, rank, step, violation, i, UINT32_MAX, edge->from,
             UINT32_MAX);
    if (violation == FACT_YES) {
      *decided = true;
      return SG_OK;
    }
  }
  return SG_OK;
}

static fact_truth_t compare_setting_value(sg_effect_operand_bytes_t value,
                                          setting_test_t expected);

/* Exact shape matching already established a complete argv. Borrow a
 * single contributed field if expanded, otherwise use quote removal. */
static SHELL_NONNULL(1, 4) sg_effect_operand_bytes_t
    source_single_field(const shell_dep_cmd_t *cmd, uint32_t token,
                        const shell_dep_word_value_t *value,
                        operand_storage_t *storage) {
  if (value && value->resolved)
    return (sg_effect_operand_bytes_t){value->first, value->first_length};
  size_t n;
  if (!decode_arg(cmd, token, storage->data, sizeof(storage->data), &n, value))
    return (sg_effect_operand_bytes_t){0};
  return (sg_effect_operand_bytes_t){storage->data, n};
}

/* The selected source spelling and its caller-certified contribution
 * are independent of where those fields land in the final argv. */
static SHELL_NONNULL(1, 2) size_t
    source_field_word(const shell_dep_cmd_t *cmd,
                      const sg_effect_operand_model_t *model) {
  size_t token = operand_slot_for_width(model, cmd->token_count);
  return token && token < cmd->token_count &&
                 (!model->source_spelling.length ||
                  same_operand_word(cmd->tokens[token], cmd->token_lens[token],
                                    model->source_spelling))
             ? token
             : 0;
}

typedef struct {
  size_t lower, upper;
} source_field_count_t;

static SHELL_NONNULL(1) fact_truth_t
    source_field_count_grade(const sg_effect_clause_t *clause,
                             source_field_count_t count) {
  return count.lower >= clause->minimum_fields &&
                 count.upper <= clause->maximum_fields
             ? FACT_YES
         : count.upper < clause->minimum_fields ||
                 count.lower > clause->maximum_fields
             ? FACT_NO
             : FACT_UNKNOWN;
}

/* Count listed fields not known to be matches. A listed spelling at a
 * certified matched position is a real operand, not a retained fallback. */
static SHELL_NONNULL(1) size_t
    source_listed_fields(const shell_dep_word_value_t *value,
                         setting_test_t fallback) {
  shell_netstring_iter_t iter;
  shell_netstring_iter_init(&iter, value->netargv, value->length);
  shell_netstring_view_t field;
  size_t listed = 0;
  unsigned matched =
      value->pathname_positions_known ? value->pathname_match_mask : 0u;
  while (shell_netstring_iter_next(&iter, &field) == SHELL_NETSTRING_OK) {
    sg_effect_operand_bytes_t bytes = {(const char *)field.payload,
                                       field.payload_length};
    listed +=
        !(matched & 1u) && compare_setting_value(bytes, fallback) == FACT_YES;
    matched >>= 1;
  }
  return listed;
}

/* These projections run only after exact argv admission. Framing visits
 * a static source word whenever there is no resolved expansion record,
 * so that word cannot supply a pathname match. Do not retry its decoder. */
static bool admitted_static_source_word(const shell_dep_word_value_t *value) {
  return !value || !value->resolved;
}

/* Cardinality and data placement use the same validated argv contribution.
 * An ordinary fallback-looking field can be an actual matched name. */
static SHELL_NONNULL(1, 4) source_field_count_t
    source_word_cardinality(const shell_dep_cmd_t *cmd, uint32_t token,
                            setting_test_t fallback, operand_storage_t *storage,
                            const shell_dep_word_value_t *value,
                            bool matches_only) {
  size_t count = shell_command_certified_field_count(value);
  unsigned evidence = value ? value->pathname_evidence : 0;
  if (!count || evidence == SHELL_WORD_PATHNAME_MATCHED)
    return (source_field_count_t){count, count};
  if (matches_only) {
    if (admitted_static_source_word(value) ||
        evidence == SHELL_WORD_PATHNAME_UNMATCHED)
      return (source_field_count_t){0, 0};
    if (shell_word_has_mixed_pathname_matches(evidence)) {
      size_t exact = shell_word_mixed_match_count(value);
      return exact ? (source_field_count_t){exact, exact}
                   : (source_field_count_t){1, count - 1u};
    }
    return (source_field_count_t){0, count};
  }
  if (!fallback.bytes.length ||
      evidence == SHELL_WORD_PATHNAME_MATCHES_WITH_LITERALS)
    return (source_field_count_t){count, count};
  size_t listed;
  if (count == 1) {
    sg_effect_operand_bytes_t field =
        source_single_field(cmd, token, value, storage);
    if (!field.data)
      return (source_field_count_t){0, 1};
    listed = compare_setting_value(field, fallback) == FACT_YES;
  } else {
    listed = source_listed_fields(value, fallback);
  }
  size_t unlisted = count - listed;
  if (evidence == SHELL_WORD_PATHNAME_UNMATCHED)
    return (source_field_count_t){unlisted, unlisted};
  if (evidence == SHELL_WORD_PATHNAME_MIXED) {
    if (value->pathname_positions_known)
      return (source_field_count_t){unlisted, unlisted};
    /* Count the union of unlisted fields and certified pathname matches.
     * With only cardinality evidence, their intersection is unknown. */
    size_t matches = shell_word_mixed_match_count(value);
    size_t minimum = matches ? matches : 1u;
    size_t maximum = matches ? matches : count - 1u;
    return (source_field_count_t){unlisted > minimum ? unlisted : minimum,
                                  unlisted +
                                      (listed < maximum ? listed : maximum)};
  }
  return (source_field_count_t){unlisted, count};
}

static SHELL_NONNULL(1, 2, 4) fact_truth_t
    source_word_field_count(const shell_dep_cmd_t *cmd,
                            const sg_effect_clause_t *clause, size_t token,
                            operand_storage_t *storage,
                            const shell_dep_word_value_t *value) {
  setting_test_t fallback = {.kind = SETTING_LITERAL,
                             .bytes = clause->operand_model->literal_fallback};
  return source_field_count_grade(
      clause,
      source_word_cardinality(cmd, (uint32_t)token, fallback, storage, value,
                              clause->count_only_pathname_matches));
}

/* Check every exact field, not just singleton expansions: a split or
 * composed source word can contribute a mix of ordinary names and a retained
 * fallback. Without provenance, byte equality is not a proved miss. */
static SHELL_NONNULL(1, 4) fact_truth_t
    source_word_fallback_free(const shell_dep_cmd_t *cmd, uint32_t token,
                              setting_test_t fallback,
                              operand_storage_t *storage,
                              const shell_dep_word_value_t *value,
                              bool require_pathname_evidence) {
  if (value && (value->pathname_evidence == SHELL_WORD_PATHNAME_UNMATCHED ||
                value->pathname_evidence == SHELL_WORD_PATHNAME_MIXED))
    return FACT_NO;
  size_t count = shell_command_certified_field_count(value);
  if (!count ||
      (value &&
       (value->pathname_evidence == SHELL_WORD_PATHNAME_MATCHED ||
        value->pathname_evidence == SHELL_WORD_PATHNAME_MATCHES_WITH_LITERALS)))
    return FACT_YES;
  if (require_pathname_evidence)
    return admitted_static_source_word(value) ? FACT_NO : FACT_UNKNOWN;
  if (count == 1) {
    sg_effect_operand_bytes_t bytes =
        source_single_field(cmd, token, value, storage);
    return bytes.data && compare_setting_value(bytes, fallback) == FACT_NO
               ? FACT_YES
               : FACT_UNKNOWN;
  }
  return source_listed_fields(value, fallback) ? FACT_UNKNOWN : FACT_YES;
}

typedef struct {
  size_t start, end;
} source_data_span_t;

/* A selected word contributes its whole exact span. A zero-width
 * contribution is represented by its insertion boundary, including the
 * last data position before reserved footer operands. */
static bool source_span_in_data(source_data_span_t data, size_t first,
                                size_t count) {
  return first >= data.start && first <= data.end && count <= data.end - first;
}

/* Exact command shape bounds all constituent cardinalities. Count only
 * selected lexical words, but advance past every exact contribution when
 * locating their starts in the declared final argv data window. */
static SHELL_NONNULL(1, 2, 4, 5) fact_truth_t
    source_tail_field_count(const shell_dep_node_t *node,
                            const sg_effect_clause_t *clause, size_t token,
                            operand_storage_t *storage,
                            command_subject_index_t *subjects, size_t first,
                            source_data_span_t data) {
  const sg_effect_operand_model_t *model = clause->operand_model;
  source_field_count_t total = {0};
  bool check_fallback =
      clause->kind == SG_EFFECT_COMMAND_SOURCE_TAIL_NO_GLOB_FALLBACK;
  bool each = check_fallback ||
              clause->kind == SG_EFFECT_COMMAND_EACH_SOURCE_WORD_FIELDS;
  bool seen = false;
  fact_truth_t all = FACT_YES;
  setting_test_t fallback = {.kind = SETTING_SET,
                             .bytes = model->literal_fallback};
  setting_test_t selected = {.kind = SETTING_SET,
                             .bytes = model->source_spelling};
  for (size_t t = token; t < node->cmd.token_count; ++t) {
    sg_effect_operand_bytes_t raw = {node->cmd.tokens[t],
                                     node->cmd.token_lens[t]};
    bool included = !selected.bytes.length ||
                    compare_setting_value(raw, selected) == FACT_YES;
    if (!included && !data.start && data.end == SIZE_MAX)
      continue;
    const shell_dep_word_value_t *value =
        shell_command_argument_value(node, subjects->arguments, (uint32_t)t);
    size_t count = shell_command_certified_field_count(value);
    if (included) {
      if (!source_span_in_data(data, first, count))
        return FACT_NO;
      seen = true;
      if (each) {
        fact_truth_t grade =
            check_fallback
                ? source_word_fallback_free(
                      &node->cmd, (uint32_t)t, fallback, storage, value,
                      clause->source_require_pathname_evidence)
                : source_field_count_grade(
                      clause, source_word_cardinality(
                                  &node->cmd, (uint32_t)t, fallback, storage,
                                  value, clause->count_only_pathname_matches));
        if (grade == FACT_NO)
          return FACT_NO;
        if (grade == FACT_UNKNOWN)
          all = FACT_UNKNOWN;
      } else {
        source_field_count_t contribution =
            source_word_cardinality(&node->cmd, (uint32_t)t, fallback, storage,
                                    value, clause->count_only_pathname_matches);
        total.lower += contribution.lower;
        total.upper += contribution.upper;
      }
    }
    first += count;
  }
  if (!seen && clause->source_require_occurrence)
    return FACT_NO;
  if (each)
    return seen ? all : FACT_UNKNOWN;
  return source_field_count_grade(clause, total);
}

static fact_truth_t
source_fields_requirement(const shell_dep_node_t *node,
                          const sg_effect_clause_t *clause,
                          operand_storage_t *storage, sg_error_t *error,
                          command_subject_index_t *subjects) {
  const sg_effect_operand_model_t *model = clause->operand_model;
  const shell_dep_word_value_t *head;
  size_t length;
  fact_truth_t scope =
      modeled_operand_scope(node, model, subjects->arguments, storage->data,
                            sizeof(storage->data), &length, &head);
  if (scope != FACT_YES)
    return scope == FACT_NO ? FACT_NO : FACT_UNKNOWN;

  bool tail = source_field_tail_kind(clause->kind);
  size_t token = tail ? model->argument : source_field_word(&node->cmd, model);
  bool missing = !token || token > node->cmd.token_count;
  if (missing && !clause->source_require_occurrence)
    return operand_requirement_violation(node, clause, SHAPE_UNPROVED,
                                         FACT_UNKNOWN, error, subjects);

  fact_truth_t shape =
      memoized_command_test(subjects, node, model->shape_policy, error);
  if (*error != SG_OK)
    return FACT_UNKNOWN;
  operand_shape_t certified = shape == FACT_YES  ? SHAPE_MATCHED
                              : shape == FACT_NO ? SHAPE_EXCLUDED
                                                 : SHAPE_UNPROVED;
  if (shape != FACT_YES)
    return operand_requirement_violation(node, clause, certified, FACT_UNKNOWN,
                                         error, subjects);

  fact_truth_t proved;
  if (missing) {
    proved = FACT_NO;
  } else if (tail) {
    proved = source_tail_field_count(node, clause, token, storage, subjects, 0,
                                     (source_data_span_t){0, SIZE_MAX});
  } else {
    const shell_dep_word_value_t *value = shell_command_argument_value(
        node, subjects->arguments, (uint32_t)token);
    proved = source_word_field_count(&node->cmd, clause, token, storage, value);
  }
  return operand_requirement_violation(node, clause, certified, proved, error,
                                       subjects);
}

typedef struct {
  const shell_dep_word_value_t *value;
  bool same;
} source_literal_comparison_t;

static SHELL_NONNULL(3) bool source_literal_byte(unsigned char byte,
                                                 size_t offset, void *context) {
  source_literal_comparison_t *comparison = context;
  const shell_dep_word_value_t *value = comparison->value;
  if (offset >= value->first_length ||
      byte != (unsigned char)value->first[offset]) {
    comparison->same = false;
    return false;
  }
  return true;
}

typedef enum {
  SOURCE_REFERENCE_NOT_CLASSIFIED,
  SOURCE_REFERENCE_OTHER,
  SOURCE_REFERENCE_MATCH,
  SOURCE_REFERENCE_OVERFLOW,
} source_reference_match_t;

/* The cached classification belongs to the source occurrence, not a rule.
 * Only consult expansion facts from this immutable evaluation snapshot. */
static SHELL_NONNULL(1, 2) origin_word_entry_t *origin_word_entry(
    command_subject_index_t *subjects, const shell_dep_node_t *node,
    uint32_t token) {
  size_t owner = (size_t)(node - subjects->graph->nodes);
  /* Same-token probes on adjacent owners no longer alias after a handful
   * of launches. The odd stride also keeps an owner's tokens distinct. */
  size_t slot = (owner + 17u * token) % ORIGIN_WORD_SLOTS;
  origin_word_entry_t *entry = &subjects->source_references->words[slot];
  if (entry->token != token || entry->owner != owner) {
    entry->token = (uint8_t)token;
    entry->owner = (uint8_t)owner;
    entry->checked = 0;
  }
  return entry;
}

/* Exact source evidence is shared by the literal and protected-name
 * obligations; neither observes the contents of the variable. */
static SHELL_NONNULL(1, 2) void classify_origin_references(
    origin_word_entry_t *entry, const char *word, size_t word_length) {
  if (!(entry->checked & ORIGIN_REFERENCES)) {
    const char *bare;
    size_t width;
    if (shell_word_bare_named_parameter(word, word_length, &bare, &width)) {
      entry->set.count = 1;
      entry->set.spans[0] = (shell_word_reference_span_t){
          (uint16_t)(bare - word), (uint16_t)width};
      entry->status = SHELL_WORD_REFERENCES_COMPLETE;
      entry->checked |= ORIGIN_BARE_REFERENCE;
    } else {
      entry->status = (uint8_t)shell_word_collect_quoted_references(
          word, word_length, &entry->set);
    }
    entry->checked |= ORIGIN_REFERENCES;
  }
}

/* Most words have few directly referenced names. An overflow is not an
 * incomplete list of possible matches: consult the same scanner. */
static SHELL_NONNULL(1, 2, 4) source_reference_match_t
    memoized_source_reference(origin_word_entry_t *entry, const char *word,
                              size_t word_length, const char *name,
                              size_t length, bool bare_only) {
  classify_origin_references(entry, word, word_length);
  if (bare_only && !(entry->checked & ORIGIN_BARE_REFERENCE))
    return SOURCE_REFERENCE_NOT_CLASSIFIED;
  if (entry->status == SHELL_WORD_REFERENCES_OVERFLOW)
    return SOURCE_REFERENCE_OVERFLOW;
  const shell_word_reference_set_t *set = &entry->set;
  if (entry->status != SHELL_WORD_REFERENCES_COMPLETE || !set->count)
    return SOURCE_REFERENCE_NOT_CLASSIFIED;
  for (uint8_t i = 0; i < set->count; ++i) {
    shell_word_reference_span_t ref = set->spans[i];
    if (ref.length == length && !memcmp(word + ref.offset, name, length))
      return SOURCE_REFERENCE_MATCH;
  }
  return SOURCE_REFERENCE_OTHER;
}

/* Leave the other evaluation paths allocation-free. The wrapper owns
 * this storage on success and every early error return. */
static SHELL_NONNULL(1, 2, 3) bool scalar_origin_prepare(
    scalar_origin_context_t *context, const shell_dep_graph_t *graph,
    sg_error_t *error) {
  if (context->events)
    return true;
  context->events =
      malloc(graph->scalar_assignment_count * sizeof(*context->events));
  if (!context->events) {
    *error = SG_ERR_MEMORY;
    return false;
  }
  shell_flow_scalar_origin_build(graph, context->events, &context->index);
  return true;
}

/* The exact lowered word has a single authoritative observation. Cache its
 * projection in the existing occurrence entry; do not make a per-rule table. */
static SHELL_NONNULL(1, 3, 4, 5) bool journal_origin_proof(
    origin_word_entry_t *entry, uint32_t token, const shell_dep_node_t *node,
    command_subject_index_t *subjects, sg_error_t *error) {
  if (!(entry->checked & ORIGIN_JOURNAL_CHECKED)) {
    entry->checked |= ORIGIN_JOURNAL_CHECKED;
    scalar_origin_context_t *origins = subjects->scalar_origins;
    if (origins && scalar_origin_prepare(origins, subjects->graph, error)) {
      uint32_t owner = (uint32_t)(node - subjects->graph->nodes);
      if (origins->command_view.owner != owner)
        shell_flow_scalar_origin_open(&origins->index, owner,
                                      &origins->command_view);
      if (shell_flow_scalar_origin_view_argument(&origins->index,
                                                 &origins->command_view, token,
                                                 &entry->inherited))
        entry->checked |= ORIGIN_JOURNAL_PRESENT;
    }
  }
  return (entry->checked & ORIGIN_JOURNAL_PRESENT) != 0;
}

static SHELL_NONNULL(1, 2, 3) void prepare_origin_model(
    source_reference_memo_t *memo, const sg_effect_operand_model_t *model,
    const shell_dep_graph_t *graph) {
  if (memo->model != model &&
      (!memo->model || !equal_operand_model(memo->model, model))) {
    memo->model = model;
    memset(memo->selected, 0, graph->node_count * sizeof(*memo->selected));
  }
}

/* Share the selected logical field independently of the protected name.
 * Different models re-project the operand; different names do not reframe
 * the command or re-decode the field mapping. */
static SHELL_NONNULL(1, 2, 3, 4, 5) origin_operand_t
    memoized_origin_operand(const shell_dep_node_t *node,
                            const sg_effect_operand_model_t *model,
                            operand_storage_t *storage, sg_error_t *error,
                            command_subject_index_t *subjects) {
  source_reference_memo_t *memo = subjects->source_references;
  prepare_origin_model(memo, model, subjects->graph);
  size_t owner = (size_t)(node - subjects->graph->nodes);
  origin_operand_t observation = memo->selected[owner];
  if (observation.status)
    return observation;
  operand_selection_t selection;
  bool candidate = model->data_window_marker.length
                       ? read_marked_operand(node, model, storage, subjects,
                                             &selection, error, true)
                       : read_modeled_operand(node, model, storage->data,
                                              sizeof(storage->data), &selection,
                                              (sg_effect_operand_bytes_t){0},
                                              error, subjects, true);
  observation = (origin_operand_t){
      .field = selection.source_field,
      .status = candidate ? ORIGIN_OPERAND_CANDIDATE : ORIGIN_OPERAND_OUTSIDE,
      .shape = (uint8_t)selection.shape,
      .token = (uint8_t)selection.source_token};
  if (*error == SG_OK)
    memo->selected[owner] = observation;
  return observation;
}

/* A pathname match is expansion evidence even when its bytes happen to
 * repeat the spelling. A mixed census without positions proves a suffix
 * contains a match only when its omitted prefix cannot hold them all. */
static SHELL_NONNULL(1) bool origin_has_pathname_match(
    const shell_dep_word_value_t *value, uint16_t field, bool suffix) {
  if (value->pathname_evidence == SHELL_WORD_PATHNAME_MATCHED)
    return true;
  if (!shell_word_has_mixed_pathname_matches(value->pathname_evidence))
    return false;
  if (value->pathname_positions_known) {
    if (field >= 16u)
      return false;
    unsigned matches = value->pathname_match_mask >> field;
    return suffix ? matches != 0 : (matches & 1u) != 0;
  }
  if (!suffix)
    return false;
  size_t count = shell_word_mixed_match_count(value);
  return field < (count ? count : 1u);
}

/* Match the parser word that contributed the selected field, not the
 * apparent equality of its bytes to a secret. A bare named scalar can
 * contribute multiple exact fields; every field of that complete simple
 * source word depends on that name. Composed expansions do not have this
 * multi-field guarantee. */
static SHELL_NONNULL(1, 3, 4, 5) fact_truth_t
    origin_word_proof(const shell_dep_node_t *node, uint32_t token,
                      const sg_effect_clause_t *clause,
                      command_subject_index_t *subjects, sg_error_t *error,
                      bool prove_nonliteral, uint16_t first_field,
                      bool suffix) {
  if (!token)
    return FACT_UNKNOWN;
  const shell_dep_word_value_t *value =
      shell_command_argument_value(node, subjects->arguments, token);
  /* Positive exact-argv membership already certified the static words. */
  if (admitted_static_source_word(value))
    return FACT_YES;
  size_t word_length = node->cmd.token_lens[token];
  if (!value->count || word_length > EFFECT_ARGV_CAPACITY)
    return FACT_UNKNOWN;
  if (prove_nonliteral && origin_has_pathname_match(value, first_field, suffix))
    return FACT_NO;
  origin_word_entry_t *entry = origin_word_entry(subjects, node, token);
  const char *word = node->cmd.tokens[token];
  bool protected = protected_parameter_kind(clause->kind);
  if (prove_nonliteral) {
    if (!(entry->checked & ORIGIN_COMPUTED_CHECKED)) {
      entry->checked |= ORIGIN_COMPUTED_CHECKED;
      if (shell_word_whole_computed_argument(word, word_length))
        entry->checked |= ORIGIN_COMPUTED;
    }
    if (entry->checked & ORIGIN_COMPUTED)
      return FACT_NO;
    classify_origin_references(entry, word, word_length);
    /* A recognized complete quoted composition with a scalar reference
     * proves a nonliteral source only for its single exact field. */
    if ((entry->checked & ORIGIN_BARE_REFERENCE) ||
        (value->count == 1u &&
         (entry->status == SHELL_WORD_REFERENCES_OVERFLOW ||
          (entry->status == SHELL_WORD_REFERENCES_COMPLETE &&
           entry->set.count))))
      return FACT_NO;
  }
  if (value->count != 1u) {
    return protected &&
                   memoized_source_reference(entry, word, word_length,
                                             clause->protected_parameter,
                                             clause->protected_parameter_length,
                                             true) == SOURCE_REFERENCE_MATCH
               ? FACT_NO
               : FACT_UNKNOWN;
  }
  if (!(entry->checked & ORIGIN_LITERAL)) {
    source_literal_comparison_t comparison = {value, true};
    size_t decoded;
    entry->literal =
        shell_word_visit_static_argument(word, word_length, source_literal_byte,
                                         &comparison, &decoded) &&
        comparison.same && decoded == value->first_length;
    entry->checked |= ORIGIN_LITERAL;
  }
  if (entry->literal)
    return FACT_YES;
  if (protected) {
    source_reference_match_t reference = memoized_source_reference(
        entry, word, word_length, clause->protected_parameter,
        clause->protected_parameter_length, false);
    if (reference == SOURCE_REFERENCE_MATCH)
      return FACT_NO;
    if (journal_origin_proof(entry, token, node, subjects, error)) {
      uint64_t protected_bit = shell_flow_scalar_origin_bit(
          &subjects->scalar_origins->index, clause->protected_parameter,
          clause->protected_parameter_length);
      return entry->inherited & protected_bit ? FACT_NO : FACT_UNKNOWN;
    }
    if (reference == SOURCE_REFERENCE_OVERFLOW && *error == SG_OK &&
        shell_word_quoted_scalar_uses(word, word_length,
                                      clause->protected_parameter,
                                      clause->protected_parameter_length))
      return FACT_NO;
  }

  return FACT_UNKNOWN;
}

/* The selector maps its first logical field to an original token.
 * The owner-wide mask is independent of the model, starting token, and
 * protected name. A selected multi-field word is still unproved when
 * only some of its fields are in the suffix. */
static SHELL_NONNULL(1, 3, 4, 5) fact_truth_t
    origin_tail_proof(const shell_dep_node_t *node, uint32_t first,
                      const sg_effect_clause_t *clause,
                      command_subject_index_t *subjects, sg_error_t *error,
                      bool prove_nonliteral, uint16_t first_field) {
  if (!first)
    return FACT_UNKNOWN;
  size_t owner = (size_t)(node - subjects->graph->nodes);
  uint64_t *known = &subjects->source_references->contributing_words[owner];
  if (!*known) {
    uint64_t mask = 1u;
    for (uint32_t token = 1u; token < node->cmd.token_count; ++token) {
      const shell_dep_word_value_t *value =
          shell_command_argument_value(node, subjects->arguments, token);
      /* Exact membership certified every unresolved static word during
       * framing. Erased words are also irrelevant to the suffix proof. */
      if (value && value->resolved && value->count)
        mask |= UINT64_C(1) << token;
    }
    *known = mask;
  }
  fact_truth_t proof = FACT_YES;
  for (uint64_t pending = *known & (UINT64_MAX << first); pending;
       pending &= pending - 1u) {
    uint32_t token = shell_ctz64(pending);
    fact_truth_t next = origin_word_proof(
        node, token, clause, subjects, error, prove_nonliteral,
        token == first ? first_field : 0u, true);
    if (*error != SG_OK)
      return FACT_UNKNOWN;
    if (next == FACT_NO)
      return FACT_NO;
    if (next < proof)
      proof = next;
  }
  return proof;
}

/* Only a selection from the admitted direct shape owns a source proof.
 * Policy membership alone is not origin. */
static fact_truth_t source_origin_requirement(const shell_dep_node_t *node,
                                              const sg_effect_clause_t *clause,
                                              operand_storage_t *storage,
                                              sg_error_t *error,
                                              command_subject_index_t *subjects,
                                              bool prove_nonliteral) {
  origin_operand_t observation = memoized_origin_operand(
      node, clause->operand_model, storage, error, subjects);
  if (observation.status == ORIGIN_OPERAND_OUTSIDE)
    return FACT_NO;
  if (*error != SG_OK || !direct_operand_owner(&node->cmd))
    return FACT_UNKNOWN;
  fact_truth_t proof =
      source_tail_kind(clause->kind)
          ? origin_tail_proof(node, observation.token, clause, subjects, error,
                              prove_nonliteral, observation.field)
          : origin_word_proof(node, observation.token, clause, subjects, error,
                              prove_nonliteral, observation.field, false);
  if (*error != SG_OK)
    return FACT_UNKNOWN;
  return operand_requirement_violation(
      node, clause, (operand_shape_t)observation.shape, proof, error, subjects);
}

typedef enum {
  SETTING_UNTESTED,
  SETTING_UNPROVED,
  SETTING_ABSENT,
  SETTING_MATCH,
  SETTING_MISMATCH,
  SETTING_WRONG_HELPER,
} setting_evidence_t;

static fact_truth_t setting_satisfies(setting_evidence_t value) {
  return value == SETTING_MATCH ? FACT_YES
         : value == SETTING_MISMATCH || value == SETTING_WRONG_HELPER
             ? FACT_NO
             : FACT_UNKNOWN;
}

/* Both argv and environment select one exact value before comparing it.
 * A finite set's framing and cardinality were checked at installation. */
static fact_truth_t compare_setting_value(sg_effect_operand_bytes_t value,
                                          setting_test_t expected) {
  if (expected.kind == SETTING_DECIMAL)
    return value.length ? decimal_quantity_test(
                              value.data, value.length, expected.decimal.low,
                              expected.decimal.high, expected.decimal.units,
                              expected.decimal.maximum_fraction_digits,
                              expected.decimal.unbounded)
                        : FACT_UNKNOWN;
  if (expected.kind == SETTING_LITERAL)
    return equal_operand_bytes(value, expected.bytes) ? FACT_YES : FACT_NO;
  return setting_value_in_set(value, expected.bytes,
                              expected.kind == SETTING_PREFIX_SET)
             ? FACT_YES
             : FACT_NO;
}

static SHELL_NONNULL(1, 2) setting_evidence_t
    setting_value_evidence(const sg_effect_clause_t *clause,
                           const unsigned char *value, size_t length) {
  fact_truth_t grade = compare_setting_value(
      (sg_effect_operand_bytes_t){(const char *)value, length},
      explicit_setting_test(clause));
  return grade == FACT_YES  ? SETTING_MATCH
         : grade == FACT_NO ? SETTING_MISMATCH
                            : SETTING_UNPROVED;
}

static SHELL_NONNULL(1) bool option_takes_next_value(
    const shell_netstring_view_t *field, sg_effect_operand_bytes_t name,
    sg_effect_operand_bytes_t alias) {
  return same_operand_word(field->payload, field->payload_length, name) ||
         same_operand_word(field->payload, field->payload_length, alias);
}

typedef struct {
  sg_effect_operand_bytes_t options[EFFECT_SETTING_SET_LIMIT];
  size_t count;
} window_option_view_t;

static SHELL_NONNULL(2) void window_option_view(
    sg_effect_operand_bytes_t options, window_option_view_t *out) {
  out->count = 0;
  if (!options.length)
    return;
  shell_netstring_iter_t iter;
  shell_netstring_iter_init(&iter, (const unsigned char *)options.data,
                            options.length);
  shell_netstring_view_t field;
  while (shell_netstring_iter_next(&iter, &field) == SHELL_NETSTRING_OK)
    out->options[out->count++] = (sg_effect_operand_bytes_t){
        (const char *)field.payload, field.payload_length};
}

static SHELL_NONNULL(1, 2) bool window_takes_value(
    const window_option_view_t *extra, const shell_netstring_view_t *field) {
  for (size_t j = 0; j < extra->count; ++j)
    if (same_operand_word(field->payload, field->payload_length,
                          extra->options[j]))
      return true;
  return false;
}

typedef enum {
  OPAQUE_OPTION_NONE,
  OPAQUE_OPTION_EXPECT_VALUE,
  OPAQUE_OPTION_WITH_VALUE,
  OPAQUE_OPTION_EMPTY_VALUE,
} opaque_option_t;

static SHELL_NONNULL(1, 2) opaque_option_t
    opaque_setting_option(const window_option_view_t *options,
                          const shell_netstring_view_t *field) {
  for (size_t j = 0; j < options->count; ++j) {
    sg_effect_operand_bytes_t name = options->options[j];
    if (field->payload_length < name.length ||
        memcmp(field->payload, name.data, name.length))
      continue;
    if (field->payload_length == name.length)
      return OPAQUE_OPTION_EXPECT_VALUE;
    if (field->payload[name.length] == '=')
      return field->payload_length == name.length + 1u
                 ? OPAQUE_OPTION_EMPTY_VALUE
                 : OPAQUE_OPTION_WITH_VALUE;
  }
  return OPAQUE_OPTION_NONE;
}

static SHELL_NONNULL(1) void add_window_short_option(
    uint64_t *bits, sg_effect_operand_bytes_t option) {
  if (option.length == 2u && option.data[0] == '-' && option.data[1] != '-') {
    unsigned code = (unsigned char)option.data[1];
    bits[code / 64u] |= UINT64_C(1) << (code % 64u);
  }
}

/* The admitted invocation decides whether the first byte denotes a
 * short-option cluster. A value-taking member owns the remaining bytes,
 * so letters in that suffix cannot introduce another option. */
static SHELL_NONNULL(1, 2) size_t
    window_short_cluster_value_offset(const uint64_t *values,
                                      const shell_netstring_view_t *field) {
  size_t len = field->payload_length;
  const unsigned char *text = field->payload;
  if (len < 3u || text[0] != '-' || text[1] == '-')
    return 0;
  for (size_t j = 1; j < len; ++j) {
    unsigned code = text[j];
    if (values[code / 64u] & (UINT64_C(1) << (code % 64u)))
      return j + 1u;
  }
  return 0;
}

static SHELL_NONNULL(1, 2) void window_short_value_options(
    const window_option_view_t *extra, uint64_t *bits,
    sg_effect_operand_bytes_t value, sg_effect_operand_bytes_t alias) {
  memset(bits, 0, 4u * sizeof *bits);
  for (size_t i = 0; i < extra->count; ++i)
    add_window_short_option(bits, extra->options[i]);
  add_window_short_option(bits, value);
  add_window_short_option(bits, alias);
}

enum {
  SETTING_SHORT_RESET = 1,
  SETTING_SHORT_OPAQUE,
  SETTING_SHORT_ACCEPT,
  SETTING_SHORT_REJECT,
  SETTING_SHORT_EXPLICIT,
};

typedef struct {
  const unsigned char *value;
  size_t length;
  setting_evidence_t last;
  bool opaque;
} setting_selection_t;

static SHELL_NONNULL(1) bool add_short_setting_marker(
    uint8_t *actions, sg_effect_operand_bytes_t marker, unsigned action) {
  if (!valid_short_setting_option(marker))
    return false;
  actions[(unsigned char)marker.data[1]] = (uint8_t)action;
  return true;
}

/* The validated grammar has disjoint marker roles. A reset begins a
 * new precedence window regardless of the previous explicit value. */
static SHELL_NONNULL(1, 3) void apply_setting_marker(
    setting_selection_t *selection, unsigned action,
    const setting_marker_value_t *values, bool explicit_over_opaque) {
  if (action == SETTING_SHORT_RESET) {
    *selection = (setting_selection_t){.last = SETTING_ABSENT};
  } else if (action == SETTING_SHORT_OPAQUE) {
    selection->opaque = true;
    if (!explicit_over_opaque) {
      selection->value = NULL;
      selection->last = SETTING_UNPROVED;
    }
  } else if (action == SETTING_SHORT_ACCEPT || action == SETTING_SHORT_REJECT) {
    selection->last =
        action == SETTING_SHORT_ACCEPT ? SETTING_MATCH : SETTING_MISMATCH;
  } else {
    sg_effect_operand_bytes_t value =
        values[action - SETTING_SHORT_EXPLICIT].value;
    selection->value = (const unsigned char *)value.data;
    selection->length = value.length;
  }
}

/* The admitted shape declares the option grammar and precedence. Scan
 * exact frames, never lexical spellings and never a guessed default. */
static SHELL_NONNULL(1, 2) setting_evidence_t
    scan_explicit_setting(const sg_effect_clause_t *clause,
                          const unsigned char *frames, size_t length) {
  sg_effect_operand_bytes_t prefix = clause->operand_model->operand_prefix;
  bool whole_marker = clause->kind == SG_EFFECT_COMMAND_LAST_MARKER_IS;
  bool absent_marker = clause->kind == SG_EFFECT_COMMAND_MARKER_ABSENT;
  bool hybrid = mixed_named_option_kind(clause->kind);
  bool short_value =
      clause->kind == SG_EFFECT_COMMAND_LAST_SHORT_OPTION_IN_SET ||
      (clause->kind == SG_EFFECT_COMMAND_LAST_OPTION_DECIMAL_RANGE &&
       valid_short_setting_option(prefix));
  bool separate_value = short_value || hybrid ||
                        clause->kind == SG_EFFECT_COMMAND_LAST_OPTION_VALUE_IS;
  bool skip_value = false;
  window_option_view_t extra;
  window_option_view(clause->operand_model->window_value_options, &extra);
  window_option_view_t reset;
  window_option_view(clause->operand_model->setting_fallback_markers, &reset);
  window_option_view_t opaque;
  window_option_view(clause->operand_model->setting_opaque_markers, &opaque);
  window_option_view_t opaque_options;
  window_option_view(clause->operand_model->setting_opaque_value_options,
                     &opaque_options);
  bool expect_opaque_value = false;
  bool explicit_over_opaque =
      clause->operand_model->setting_explicit_over_opaque;
  setting_marker_value_t marker_values[EFFECT_SETTING_SET_LIMIT];
  size_t marker_count = 0;
  if (clause->operand_model->setting_marker_values.length) {
    sg_effect_operand_bytes_t spec =
        clause->operand_model->setting_marker_values;
    shell_netstring_iter_t marker_iter;
    shell_netstring_iter_init(&marker_iter, (const unsigned char *)spec.data,
                              spec.length);
    while (marker_count < EFFECT_SETTING_SET_LIMIT &&
           read_setting_marker(&marker_iter, &marker_values[marker_count]))
      ++marker_count;
  }
  bool expect_value = false;
  bool empty_is_value = clause->operand_model->setting_empty_is_value;
  sg_effect_operand_bytes_t rejecting = clause->operand_model->rejecting_marker;
  sg_effect_operand_bytes_t short_option =
      short_value ? prefix
      : hybrid    ? clause->operand_model->setting_short_alias
                  : (sg_effect_operand_bytes_t){0};
  sg_effect_operand_bytes_t stop = clause->operand_model->setting_stop_marker;
  bool stop_at_operand = clause->operand_model->setting_stop_at_operand;
  bool clusters = clause->operand_model->window_short_option_clusters;
  uint64_t short_values[4] = {0}, short_opaque[4] = {0};
  uint8_t short_markers[128] = {0};
  bool has_short_markers = false;
  if (clusters) {
    window_short_value_options(&extra, short_values, short_option,
                               (sg_effect_operand_bytes_t){0});
    for (size_t i = 0; i < opaque_options.count; ++i)
      add_window_short_option(short_opaque, opaque_options.options[i]);
    for (size_t i = 0; i < 4; ++i)
      short_values[i] |= short_opaque[i];
    if (whole_marker) {
      has_short_markers |=
          add_short_setting_marker(short_markers, prefix, SETTING_SHORT_ACCEPT);
      has_short_markers |= add_short_setting_marker(short_markers, rejecting,
                                                    SETTING_SHORT_REJECT);
    } else if (absent_marker) {
      has_short_markers |=
          add_short_setting_marker(short_markers, prefix, SETTING_SHORT_REJECT);
    }
    for (size_t i = 0; i < reset.count; ++i)
      has_short_markers |= add_short_setting_marker(
          short_markers, reset.options[i], SETTING_SHORT_RESET);
    for (size_t i = 0; i < opaque.count; ++i)
      has_short_markers |= add_short_setting_marker(
          short_markers, opaque.options[i], SETTING_SHORT_OPAQUE);
    for (size_t i = 0; i < marker_count; ++i)
      has_short_markers |= add_short_setting_marker(
          short_markers, marker_values[i].marker, SETTING_SHORT_EXPLICIT + i);
  }
  shell_netstring_iter_t iter;
  shell_netstring_iter_init(&iter, frames, length);
  setting_selection_t selection = {.last = absent_marker ? SETTING_MATCH
                                                         : SETTING_ABSENT};
  for (;;) {
    shell_netstring_view_t field;
    shell_netstring_status_t status = shell_netstring_iter_next(&iter, &field);
    if (status == SHELL_NETSTRING_DONE ||
        (status == SHELL_NETSTRING_OK && !expect_value && !skip_value &&
         !expect_opaque_value &&
         ((stop.length &&
           same_operand_word(field.payload, field.payload_length, stop)) ||
          (clause->operand_model->window_stop_at_double_dash &&
           field.payload_length == 2u && field.payload[0] == '-' &&
           field.payload[1] == '-') ||
          (stop_at_operand &&
           !setting_option_shaped(field.payload, field.payload_length)))))
      return expect_value || skip_value || expect_opaque_value
                 ? SETTING_UNPROVED
             : selection.value ? setting_value_evidence(clause, selection.value,
                                                        selection.length)
             : selection.last == SETTING_ABSENT && selection.opaque
                 ? SETTING_UNPROVED
                 : selection.last;
    if (status != SHELL_NETSTRING_OK)
      return SETTING_UNPROVED;
    if (expect_opaque_value) {
      if (!field.payload_length)
        return SETTING_UNPROVED;
      expect_opaque_value = false;
      continue;
    }
    if (skip_value) {
      skip_value = false;
      continue;
    }
    if (!expect_value && window_takes_value(&extra, &field)) {
      skip_value = true;
      continue;
    }
    opaque_option_t option = OPAQUE_OPTION_NONE;
    if (clusters && !expect_value && field.payload_length > 1u &&
        field.payload[0] == '-' && field.payload[1] != '-') {
      /* Only bytes before the first value-taking member are flags. Its
       * inline suffix and any consumed next field never take part. */
      size_t offset = window_short_cluster_value_offset(short_values, &field);
      if (has_short_markers) {
        size_t end = offset ? offset - 1u : field.payload_length;
        for (size_t i = 1; i < end; ++i) {
          unsigned code = field.payload[i];
          if (code >= sizeof short_markers || !short_markers[code])
            continue;
          if (absent_marker)
            return SETTING_MISMATCH;
          apply_setting_marker(&selection, short_markers[code], marker_values,
                               explicit_over_opaque);
        }
      }
      if (offset) {
        unsigned code = field.payload[offset - 1u];
        if (short_opaque[code / 64u] & (UINT64_C(1) << (code % 64u))) {
          option = offset == field.payload_length ? OPAQUE_OPTION_EXPECT_VALUE
                                                  : OPAQUE_OPTION_WITH_VALUE;
        } else {
          bool selected = short_option.length &&
                          code == (unsigned char)short_option.data[1];
          if (!selected)
            skip_value = offset == field.payload_length;
          else if (offset == field.payload_length)
            expect_value = true;
          else {
            selection.value = field.payload + offset;
            selection.length = field.payload_length - offset;
          }
          continue;
        }
      } else if (field.payload_length == 2u && has_short_markers &&
                 field.payload[1] < sizeof short_markers &&
                 short_markers[field.payload[1]]) {
        continue;
      }
    }
    if (!expect_value && window_takes_value(&reset, &field)) {
      apply_setting_marker(&selection, SETTING_SHORT_RESET, marker_values,
                           explicit_over_opaque);
      continue;
    }
    if (!expect_value) {
      if (option == OPAQUE_OPTION_NONE)
        option = opaque_setting_option(&opaque_options, &field);
      if (option == OPAQUE_OPTION_EMPTY_VALUE)
        return SETTING_UNPROVED;
      if (option != OPAQUE_OPTION_NONE) {
        expect_opaque_value = option == OPAQUE_OPTION_EXPECT_VALUE;
        apply_setting_marker(&selection, SETTING_SHORT_OPAQUE, marker_values,
                             explicit_over_opaque);
        continue;
      }
    }
    if (!expect_value && window_takes_value(&opaque, &field)) {
      apply_setting_marker(&selection, SETTING_SHORT_OPAQUE, marker_values,
                           explicit_over_opaque);
      continue;
    }
    if (!expect_value) {
      size_t j = 0;
      while (j < marker_count &&
             !same_operand_word(field.payload, field.payload_length,
                                marker_values[j].marker))
        ++j;
      if (j != marker_count) {
        apply_setting_marker(&selection, SETTING_SHORT_EXPLICIT + j,
                             marker_values, explicit_over_opaque);
        continue;
      }
    }
    if (separate_value) {
      if (expect_value) {
        if (!field.payload_length && !empty_is_value)
          return SETTING_UNPROVED;
        selection.value = field.payload;
        selection.length = field.payload_length;
        expect_value = false;
      } else if (option_takes_next_value(&field, prefix, short_option)) {
        if (clause->operand_model->setting_equals_only)
          return SETTING_UNPROVED;
        expect_value = true;
      } else if (short_option.length &&
                 field.payload_length > short_option.length &&
                 !memcmp(field.payload, short_option.data,
                         short_option.length)) {
        selection.value = field.payload + short_option.length;
        selection.length = field.payload_length - short_option.length;
      } else if (hybrid && field.payload_length > prefix.length &&
                 field.payload[prefix.length] == '=' &&
                 !memcmp(field.payload, prefix.data, prefix.length)) {
        size_t start = prefix.length + 1u;
        if (field.payload_length == start && !empty_is_value)
          return SETTING_UNPROVED;
        selection.value = field.payload + start;
        selection.length = field.payload_length - start;
      }
      continue;
    }
    if (absent_marker) {
      if (same_operand_word(field.payload, field.payload_length, prefix))
        return SETTING_MISMATCH;
      continue;
    }
    if (whole_marker) {
      if (same_operand_word(field.payload, field.payload_length, prefix))
        selection.last = SETTING_MATCH;
      else if (same_operand_word(field.payload, field.payload_length,
                                 rejecting))
        selection.last = SETTING_MISMATCH;
      continue;
    }
    if (!operand_prefix((const char *)field.payload, field.payload_length,
                        prefix))
      continue;
    size_t value_length = field.payload_length - prefix.length;
    if (!value_length && !empty_is_value)
      return SETTING_UNPROVED;
    selection.value = field.payload + prefix.length;
    selection.length = value_length;
  }
}

typedef struct {
  shell_netstring_view_t field;
  shell_netstring_iter_t remainder;
  sg_effect_operand_bytes_t prefix;
  bool absolute_only;
} path_tail_t;

/* The first record was already decoded during selection. The remaining
 * records had their framing validated at the argv boundary. */
static SHELL_NONNULL(1,
                     2) void path_tail_init(path_tail_t *tail,
                                            const shell_netstring_view_t *first,
                                            size_t length) {
  *tail = (path_tail_t){.field = *first};
  shell_netstring_iter_init(&tail->remainder,
                            first->record + first->record_length,
                            length - first->record_length);
}

/* Netargv framing can carry binary data, but a pathname cannot. */
static SHELL_NONNULL(1, 2, 3) bool path_field_document(
    const shell_dep_cmd_t *cmd, const shell_netstring_view_t *field,
    shell_dep_doc_t *doc) {
  if (!field->payload_length ||
      memchr(field->payload, 0, field->payload_length))
    return false;
  *doc = operand_file_document(cmd, (const char *)field->payload,
                               (uint32_t)field->payload_length);
  return true;
}

/* Read one requested path (YES), an unproved field (UNKNOWN), or exhaustion
 * (NO). The yielded document borrows the exact operand bytes. */
static SHELL_NONNULL(1, 2, 3) fact_truth_t
    path_tail_next(path_tail_t *tail, const shell_dep_cmd_t *cmd,
                   shell_dep_doc_t *doc) {
  if (!tail->field.record &&
      shell_netstring_iter_next(&tail->remainder, &tail->field) !=
          SHELL_NETSTRING_OK)
    return FACT_NO;
  shell_netstring_view_t field = tail->field;
  tail->field.record = NULL;
  if (tail->prefix.length) {
    if (field.payload_length <= tail->prefix.length ||
        memcmp(field.payload, tail->prefix.data, tail->prefix.length))
      return FACT_UNKNOWN;
    field.payload += tail->prefix.length;
    field.payload_length -= tail->prefix.length;
  }
  if (tail->absolute_only && (!field.payload_length || field.payload[0] != '/'))
    return FACT_UNKNOWN;
  return path_field_document(cmd, &field, doc) ? FACT_YES : FACT_UNKNOWN;
}

typedef struct {
  const sg_effect_operand_bytes_t *roots;
  size_t count;
} path_tail_scope_t;

/* Both root and target are interpreted in the same lane. A zero root
 * count leaves that lane unresolved; another lane cannot prove it safe.
 * The target witnessing a failure can differ between lanes. */
static SHELL_NONNULL(1, 2, 3, 4) fact_truth_t
    path_tail_scopes_test(const shell_dep_graph_t *graph,
                          const shell_dep_cmd_t *cmd,
                          const path_tail_scope_t scope[2],
                          const shell_netstring_view_t *first, size_t length,
                          bool strict, unsigned maximum_depth, bool outside) {
  uint16_t alternate = cmd->cwd_alternate;
  unsigned lanes = alternate ? 2 : 1;
  path_tail_t tail;
  path_tail_init(&tail, first, length);
  fact_truth_t all[2];
  for (unsigned lane = 0; lane < lanes; lane++)
    all[lane] = scope[lane].count ? FACT_YES : FACT_UNKNOWN;
  shell_dep_doc_t doc;
  fact_truth_t field;
  while ((field = path_tail_next(&tail, cmd, &doc)) != FACT_NO) {
    for (unsigned lane = 0; lane < lanes; lane++) {
      if (!scope[lane].count || all[lane] == FACT_NO)
        continue;
      fact_truth_t inside = FACT_UNKNOWN;
      if (field == FACT_YES) {
        if (alternate) {
          doc.cwd_known = doc.cwd_absolute = true;
          doc.cwd_offset = lane ? alternate - 1u : cmd->cwd_offset;
        }
        effect_file_key_t path;
        path.length = FILE_KEY_UNREAD;
        resolve_file_key(graph, &doc, &path);
        if (path.length != FILE_KEY_UNKNOWN && !path.has_parent_component) {
          bool member =
              path_in_root_union(path.bytes, path.length, scope[lane].roots,
                                 scope[lane].count, strict, maximum_depth);
          inside = member != outside ? FACT_YES : FACT_NO;
        }
      }
      if (inside < all[lane])
        all[lane] = inside;
    }
    if (all[0] == FACT_NO && (lanes == 1 || all[1] == FACT_NO))
      return FACT_NO;
  }
  return lanes == 1 || all[0] == all[1] ? all[0] : FACT_UNKNOWN;
}

/* Root declarations are fixed, CWD-relative by role, or a protected
 * union; validation and argv selection happen before this scan. */
static SHELL_NONNULL(1, 2, 3, 4) fact_truth_t
    scoped_path_tail_test(const shell_dep_graph_t *graph,
                          const shell_dep_cmd_t *cmd,
                          const sg_effect_clause_t *clause,
                          const shell_netstring_view_t *first, size_t length) {
  sg_effect_operand_bytes_t roots[EFFECT_PATH_ROOT_LIMIT] = {
      {clause->path, clause->path_length}};
  size_t count =
      path_tail_fixed_root_union(clause->kind)
          ? read_framed_path_roots(clause->path, clause->path_length, roots)
          : 1;
  uint16_t alternate = cmd->cwd_alternate;
  unsigned lanes = alternate ? 2 : 1;
  sg_effect_operand_bytes_t cwd[2];
  path_tail_scope_t scope[2] = {{roots, count}, {roots, count}};
  if (clause->kind == SG_EFFECT_COMMAND_PATH_TAIL_IN_CWD_TREE) {
    cwd[0] = command_cwd_bytes(graph, cmd);
    if (alternate) {
      const char *first_root = graph->cwd_buf.data + cmd->cwd_offset;
      const char *other_root = graph->cwd_buf.data + alternate - 1u;
      cwd[0] = (sg_effect_operand_bytes_t){first_root, strlen(first_root)};
      cwd[1] = (sg_effect_operand_bytes_t){other_root, strlen(other_root)};
    }
    for (unsigned lane = 0; lane < lanes; lane++)
      scope[lane] = (path_tail_scope_t){
          &cwd[lane],
          cwd[lane].data &&
              valid_path_components(cwd[lane].data, cwd[lane].length, true)};
  }
  return path_tail_scopes_test(
      graph, cmd, scope, first, length, clause->path_tail_strict,
      clause->maximum_path_tail_depth,
      clause->kind == SG_EFFECT_COMMAND_PATH_TAIL_OUTSIDE_TREES);
}

typedef enum {
  EFFECT_ARGV_OUTSIDE,
  EFFECT_ARGV_UNPROVED_SCOPE,
  EFFECT_ARGV_INEXACT,
  EFFECT_ARGV_EXACT,
} effect_argv_scope_t;

/* Share direct invocation admission and exact framing for tail consumers.
 * An INEXACT frame is not suitable for any command-policy query. */
static SHELL_NONNULL(1, 2, 3, 4, 5, 6) effect_argv_scope_t frame_modeled_argv(
    const shell_dep_node_t *node, const sg_effect_operand_model_t *model,
    operand_storage_t *storage, command_subject_index_t *subjects,
    unsigned char argv[EFFECT_ARGV_CAPACITY], effect_argv_cursor_t *cursor) {
  const shell_dep_word_value_t *head;
  size_t length;
  fact_truth_t scope =
      modeled_operand_scope(node, model, subjects->arguments, storage->data,
                            sizeof(storage->data), &length, &head);
  if (scope == FACT_NO)
    return EFFECT_ARGV_OUTSIDE;
  if (scope == FACT_UNKNOWN)
    return EFFECT_ARGV_UNPROVED_SCOPE;
  return append_effect_word(argv, cursor, head, storage->data, length) &&
                 append_effect_argv(node, subjects->arguments, 1, argv, cursor)
             ? EFFECT_ARGV_EXACT
             : EFFECT_ARGV_INEXACT;
}

/* The predecessor, when requested, supplies the validated root role
 * or data marker. It is returned by the same frame walk. */
static SHELL_NONNULL(1, 2, 3, 4) bool framed_modeled_tail(
    const sg_effect_operand_model_t *model, const unsigned char *argv,
    const effect_argv_cursor_t *cursor, shell_netstring_view_t *first,
    shell_netstring_view_t *predecessor) {
  size_t index = operand_slot_for_width(model, cursor->fields);
  return index && framed_operand_view((const char *)argv, cursor->used, index,
                                      first, predecessor);
}

/* An admitted frame with exactly the declared number of preceding fields
 * has an empty suffix. A start beyond that boundary is unproved. */
static SHELL_NONNULL(1, 2, 3) setting_evidence_t
    framed_setting_evidence(const sg_effect_clause_t *clause,
                            const unsigned char *argv,
                            const effect_argv_cursor_t *cursor) {
  size_t start = clause->operand_model->argument;
  if (start > cursor->fields)
    return SETTING_UNPROVED;
  if (start == cursor->fields)
    return clause->kind == SG_EFFECT_COMMAND_MARKER_ABSENT ? SETTING_MATCH
                                                           : SETTING_ABSENT;
  shell_netstring_view_t first;
  if (!framed_modeled_tail(clause->operand_model, argv, cursor, &first, NULL))
    return SETTING_UNPROVED;
  return scan_explicit_setting(clause, first.record,
                               cursor->used - (size_t)(first.record - argv));
}

static SHELL_NONNULL(1, 2, 3, 4) fact_truth_t
    workspace_tail_test(const shell_dep_graph_t *graph,
                        const shell_dep_cmd_t *cmd,
                        const shell_netstring_view_t *root,
                        const shell_netstring_view_t *first, size_t length,
                        unsigned maximum_depth) {
  shell_dep_doc_t doc;
  if (!path_field_document(cmd, root, &doc))
    return FACT_UNKNOWN;
  effect_file_key_t key[2];
  sg_effect_operand_bytes_t roots[2];
  path_tail_scope_t scope[2] = {0};
  uint16_t alternate = cmd->cwd_alternate;
  unsigned lanes = alternate ? 2 : 1;
  for (unsigned lane = 0; lane < lanes; lane++) {
    if (alternate) {
      doc.cwd_known = doc.cwd_absolute = true;
      doc.cwd_offset = lane ? alternate - 1u : cmd->cwd_offset;
    }
    key[lane].length = FILE_KEY_UNREAD;
    resolve_file_key(graph, &doc, &key[lane]);
    if (key[lane].length != FILE_KEY_UNKNOWN &&
        !key[lane].has_parent_component) {
      roots[lane] =
          (sg_effect_operand_bytes_t){key[lane].bytes, key[lane].length};
      scope[lane] = (path_tail_scope_t){&roots[lane], 1};
    }
  }
  return path_tail_scopes_test(graph, cmd, scope, first, length, true,
                               maximum_depth, false);
}

typedef struct {
  uint8_t evidence; /* setting_evidence_t */
  uint8_t subject;  /* fact_truth_t */
} setting_projection_t;

static SHELL_NONNULL(1, 2, 3, 4) setting_evidence_t
    framed_helper_setting(const sg_effect_clause_t *clause,
                          const unsigned char *argv,
                          const effect_argv_cursor_t *cursor,
                          sg_error_t *error);

static SHELL_NONNULL(1, 2, 3, 4, 5) setting_projection_t
    observe_declared_setting(const shell_dep_node_t *node,
                             const sg_effect_clause_t *clause,
                             operand_storage_t *storage, sg_error_t *error,
                             command_subject_index_t *subjects) {
  const sg_effect_operand_model_t *model = clause->operand_model;
  unsigned char argv[EFFECT_ARGV_CAPACITY];
  effect_argv_cursor_t cursor = {0};
  effect_argv_scope_t scope =
      frame_modeled_argv(node, model, storage, subjects, argv, &cursor);
  if (scope == EFFECT_ARGV_OUTSIDE)
    return (setting_projection_t){SETTING_UNPROVED, FACT_NO};
  if (scope == EFFECT_ARGV_UNPROVED_SCOPE)
    return (setting_projection_t){
        SETTING_UNPROVED,
        modeled_operand_subject(node, clause, SHAPE_UNPROVED, error, subjects)};
  if (scope == EFFECT_ARGV_INEXACT)
    return (setting_projection_t){SETTING_UNPROVED, FACT_UNKNOWN};
  fact_truth_t shape = framed_command_test(node, model->shape_policy, argv,
                                           cursor.used, subjects, error);
  if (*error != SG_OK)
    return (setting_projection_t){SETTING_UNPROVED, FACT_UNKNOWN};
  setting_evidence_t evidence =
      shape != FACT_YES ? SETTING_UNPROVED
      : helper_last_setting_kind(clause->kind)
          ? framed_helper_setting(clause, argv, &cursor, error)
          : framed_setting_evidence(clause, argv, &cursor);
  if (evidence == SETTING_MATCH)
    return (setting_projection_t){evidence, FACT_UNKNOWN};
  fact_truth_t subject =
      clause->owner_policy == model->shape_policy
          ? shape
          : framed_command_test(node, clause->owner_policy, argv, cursor.used,
                                subjects, error);
  return (setting_projection_t){evidence, subject};
}

/* Start at one exact framed field. The wrapper and its admitted helper
 * can declare independent option windows over the same logical argv. */
static SHELL_NONNULL(1, 2, 5) fact_truth_t
    scan_option_window(const sg_effect_operand_model_t *model,
                       const unsigned char *data, size_t length, size_t start,
                       shell_netstring_view_t *first,
                       sg_effect_operand_bytes_t marker, size_t *field_index) {
  shell_netstring_view_t field;
  shell_netstring_iter_t iter;
  shell_netstring_iter_init(&iter, data, length);
  window_option_view_t extra;
  window_option_view(model->window_value_options, &extra);
  uint64_t short_values[4] = {0};
  if (model->window_short_option_clusters)
    window_short_value_options(&extra, short_values, model->setting_option,
                               model->setting_short_alias);
  bool expect_value = false;
  size_t index = start;
  for (; shell_netstring_iter_next(&iter, &field) == SHELL_NETSTRING_OK;
       ++index) {
    if (expect_value) {
      expect_value = false;
      continue;
    }
    if (model->setting_stop_at_operand &&
        !setting_option_shaped(field.payload, field.payload_length)) {
      if (!model->window_positional_data)
        return FACT_NO;
      if (field_index)
        *field_index = index;
      *first = field;
      return FACT_YES;
    }
    expect_value = option_takes_next_value(&field, model->setting_option,
                                           model->setting_short_alias) ||
                   window_takes_value(&extra, &field) ||
                   (model->window_short_option_clusters &&
                    window_short_cluster_value_offset(short_values, &field) ==
                        field.payload_length &&
                    field.payload_length > 0u);
    if (expect_value)
      continue;
    if (same_operand_word(field.payload, field.payload_length, marker)) {
      if (field_index)
        *field_index = index + 1u;
      return shell_netstring_iter_next(&iter, first) == SHELL_NETSTRING_OK
                 ? FACT_YES
                 : FACT_NO;
    }
    if (model->window_stop_at_double_dash && field.payload_length == 2u &&
        field.payload[0] == '-' && field.payload[1] == '-')
      return FACT_NO;
  }
  return expect_value ? FACT_UNKNOWN : FACT_NO;
}

/* The admitted argv is exact. Whole fields, not source tokens, delimit
 * the declared option window and its nonempty data tail. */
static SHELL_NONNULL(1, 2, 3, 4) fact_truth_t
    option_window_tail(const sg_effect_operand_model_t *model,
                       const unsigned char *argv,
                       const effect_argv_cursor_t *cursor,
                       shell_netstring_view_t *first,
                       sg_effect_operand_bytes_t marker, size_t *field_index) {
  shell_netstring_view_t field;
  size_t start = model->argument;
  if (start >= cursor->fields)
    return start == cursor->fields ? FACT_NO : FACT_UNKNOWN;
  if (!framed_modeled_tail(model, argv, cursor, &field, NULL))
    return FACT_UNKNOWN;
  return scan_option_window(model, field.record,
                            cursor->used - (size_t)(field.record - argv), start,
                            first, marker, field_index);
}

/* Join a source-word field span to the data boundary in the same exact
 * expansion. The validated frame bounds all counts. A zero-width span
 * has an insertion point, and a final explicit marker still locates an
 * empty window at that point. */
static SHELL_NONNULL(1, 2, 3, 4, 5) fact_truth_t
    windowed_source_fields(const shell_dep_node_t *node,
                           const sg_effect_clause_t *clause,
                           operand_storage_t *storage, sg_error_t *error,
                           command_subject_index_t *subjects) {
  const sg_effect_operand_model_t *model = clause->operand_model;
  unsigned char argv[EFFECT_ARGV_CAPACITY];
  effect_argv_cursor_t cursor = {0};
  effect_argv_scope_t scope =
      frame_modeled_argv(node, model, storage, subjects, argv, &cursor);
  if (scope != EFFECT_ARGV_EXACT)
    return scope == EFFECT_ARGV_OUTSIDE ? FACT_NO : FACT_UNKNOWN;
  fact_truth_t shape = framed_command_test(node, model->shape_policy, argv,
                                           cursor.used, subjects, error);
  if (*error != SG_OK)
    return FACT_UNKNOWN;
  fact_truth_t proof = FACT_UNKNOWN;
  const shell_dep_cmd_t *cmd = &node->cmd;
  bool tail = source_field_tail_kind(clause->kind);
  size_t token = tail ? model->argument : source_field_word(cmd, model);
  bool missing = !token || token > cmd->token_count;
  if (shape == FACT_YES && (!missing || clause->source_require_occurrence)) {
    sg_effect_operand_model_t layout = *model;
    layout.argument = 1u;
    layout.from_end = false;
    layout.setting_option = (sg_effect_operand_bytes_t){0};
    shell_netstring_view_t field;
    size_t index = 0;
    proof = option_window_tail(&layout, argv, &cursor, &field,
                               model->data_window_marker, &index);
    if (proof == FACT_YES || (proof == FACT_NO && index == cursor.fields)) {
      if (clause->source_footer_fields > cursor.fields - index)
        return operand_requirement_violation(node, clause, SHAPE_MATCHED,
                                             FACT_UNKNOWN, error, subjects);
      source_data_span_t data = {index,
                                 cursor.fields - clause->source_footer_fields};
      if (missing)
        return operand_requirement_violation(node, clause, SHAPE_MATCHED,
                                             FACT_NO, error, subjects);
      size_t first = 1;
      for (size_t t = 1; t < token; ++t)
        first +=
            shell_command_certified_field_count(shell_command_argument_value(
                node, subjects->arguments, (uint32_t)t));
      if (tail) {
        proof = source_tail_field_count(node, clause, token, storage, subjects,
                                        first, data);
      } else {
        const shell_dep_word_value_t *value = shell_command_argument_value(
            node, subjects->arguments, (uint32_t)token);
        proof =
            source_span_in_data(data, first,
                                shell_command_certified_field_count(value))
                ? source_word_field_count(cmd, clause, token, storage, value)
                : FACT_NO;
      }
    } else if (clause->source_require_occurrence ||
               clause->source_footer_fields) {
      /* A failed window lookup is not evidence that an occurrence is
       * absent from a declared, independently reached data window. */
      proof = FACT_UNKNOWN;
    }
  }
  return operand_requirement_violation(node, clause,
                                       shape == FACT_YES  ? SHAPE_MATCHED
                                       : shape == FACT_NO ? SHAPE_EXCLUDED
                                                          : SHAPE_UNPROVED,
                                       proof, error, subjects);
}

/* A helper setting's stop rule belongs to the inner argv only. A
 * wrapper can still use a positional metadata field before its marker. */
static SHELL_NONNULL(1, 2, 3, 4) fact_truth_t
    setting_wrapper_window_tail(const sg_effect_operand_model_t *model,
                                const unsigned char *argv,
                                const effect_argv_cursor_t *cursor,
                                shell_netstring_view_t *field,
                                size_t *field_index) {
  sg_effect_operand_model_t wrapper = *model;
  wrapper.setting_stop_at_operand = false;
  return option_window_tail(&wrapper, argv, cursor, field,
                            wrapper.helper_window_marker, field_index);
}

/* Only the fully framed logical fields participate, so quote removal
 * and split expansion cannot hide a prohibited initial byte sequence. */
static SHELL_NONNULL(1) fact_truth_t
    framed_prefix_test(const unsigned char *data, size_t length,
                       sg_effect_operand_bytes_t prefix) {
  shell_netstring_view_t field;
  shell_netstring_iter_t iter;
  shell_netstring_iter_init(&iter, data, length);
  while (shell_netstring_iter_next(&iter, &field) == SHELL_NETSTRING_OK)
    if (field.payload_length >= prefix.length &&
        !memcmp(field.payload, prefix.data, prefix.length))
      return FACT_NO;
  return FACT_YES;
}

static SHELL_NONNULL(1, 2, 3) fact_truth_t
    tail_prefix_test(const sg_effect_operand_model_t *model,
                     const unsigned char *argv,
                     const effect_argv_cursor_t *cursor) {
  if (model->argument == cursor->fields)
    return FACT_YES;
  shell_netstring_view_t field;
  if (!framed_modeled_tail(model, argv, cursor, &field, NULL))
    return FACT_UNKNOWN;
  return framed_prefix_test(field.record,
                            cursor->used - (size_t)(field.record - argv),
                            model->operand_prefix);
}

/* Known absolute identity, with normalized slash boundaries. Include
 * the parent separator so a spelling in /work is not one in /worker. */
static SHELL_NONNULL(1) size_t
    lexical_parent_span(const char *path, size_t length) {
  if (length <= 1u)
    return 0;
  size_t end = length;
  while (end && path[end - 1u] != '/')
    --end;
  return end;
}

typedef struct {
  uint32_t offset;
  bool known_absolute;
} helper_path_lane_t;

/* Both scalar and relational policy use the same lexical projection.
 * A relative request is admitted only by a declared wrapper contract. */
static SHELL_NONNULL(1, 2, 6) sg_effect_operand_bytes_t
    helper_file_lane_path(const shell_dep_graph_t *graph,
                          const sg_effect_clause_t *clause,
                          sg_effect_operand_bytes_t bytes,
                          sg_effect_operand_bytes_t prefix,
                          helper_path_lane_t lane, effect_file_key_t *key) {
  if (bytes.length <= prefix.length ||
      (prefix.length && !operand_prefix(bytes.data, bytes.length, prefix)))
    return (sg_effect_operand_bytes_t){0};
  bytes.data += prefix.length;
  bytes.length -= prefix.length;
  if (bytes.data[0] == '/')
    return valid_path_components(bytes.data, bytes.length, true)
               ? bytes
               : (sg_effect_operand_bytes_t){0};
  if (!lane.known_absolute ||
      !clause->operand_model->helper_file_relative_to_invocation)
    return (sg_effect_operand_bytes_t){0};
  key->length = FILE_KEY_UNREAD;
  shell_dep_doc_t doc = operand_file_document_at(
      bytes.data, (uint32_t)bytes.length, lane.offset, true, true);
  resolve_file_key(graph, &doc, key);
  return key->length == FILE_KEY_UNKNOWN || key->has_parent_component
             ? (sg_effect_operand_bytes_t){0}
             : (sg_effect_operand_bytes_t){key->bytes, key->length};
}

static SHELL_NONNULL(1, 2, 3, 6) sg_effect_operand_bytes_t
    helper_file_lane_field(const shell_dep_graph_t *graph,
                           const sg_effect_clause_t *clause,
                           const shell_netstring_view_t *field,
                           sg_effect_operand_bytes_t prefix,
                           helper_path_lane_t lane, effect_file_key_t *key) {
  return helper_file_lane_path(
      graph, clause,
      (sg_effect_operand_bytes_t){(const char *)field->payload,
                                  field->payload_length},
      prefix, lane, key);
}

/* An admitted path pair and target suffix use one lexical relation. A
 * definite out-of-root target is still a violation when a different target
 * is unproved; the latter cannot make the suffix safe. */
static SHELL_NONNULL(1, 2, 4, 5) fact_truth_t helper_targets_below_root(
    const shell_dep_graph_t *graph, const sg_effect_clause_t *clause,
    sg_effect_operand_bytes_t root, const shell_netstring_view_t *first,
    const unsigned char *end, sg_effect_operand_bytes_t prefix,
    helper_path_lane_t lane) {
  if (!root.data)
    return FACT_UNKNOWN;
  if (clause->path &&
      !path_in_lexical_tree(root.data, root.length, clause->path,
                            clause->path_length) &&
      !equal_operand_bytes(
          root, (sg_effect_operand_bytes_t){clause->path, clause->path_length}))
    return FACT_NO;
  shell_netstring_iter_t iter;
  shell_netstring_iter_init(&iter, first->record,
                            (size_t)(end - first->record));
  fact_truth_t result = FACT_YES;
  shell_netstring_view_t field;
  while (shell_netstring_iter_next(&iter, &field) == SHELL_NETSTRING_OK) {
    effect_file_key_t key;
    sg_effect_operand_bytes_t target =
        helper_file_lane_field(graph, clause, &field, prefix, lane, &key);
    if (!target.data)
      result = FACT_UNKNOWN;
    else if (target.length <= root.length ||
             !path_in_lexical_tree(target.data, target.length, root.data,
                                   root.length))
      return FACT_NO;
    if (clause->kind == SG_EFFECT_COMMAND_HELPER_TARGET_BELOW_ROOT)
      break;
  }
  return result;
}

/* Both operands of this declared helper relation belong to one invocation
 * directory lane. Unrelated launches do not share this guarantee. */
static SHELL_NONNULL(1, 2, 3, 4, 5) fact_truth_t helper_path_relation_lane(
    const shell_dep_graph_t *graph, const sg_effect_clause_t *clause,
    const shell_netstring_view_t *first, const shell_netstring_view_t *second,
    const unsigned char *end, helper_path_lane_t lane) {
  const sg_effect_operand_model_t *model = clause->operand_model;
  sg_effect_operand_bytes_t left_prefix = model->helper_path_prefix;
  sg_effect_operand_bytes_t right_prefix = model->helper_second_path_prefix;
  if (!right_prefix.length)
    right_prefix = left_prefix;
  effect_file_key_t left_key, right_key;
  sg_effect_operand_bytes_t left = helper_file_lane_field(
      graph, clause, first, left_prefix, lane, &left_key);
  if (helper_root_target_kind(clause->kind))
    return helper_targets_below_root(graph, clause, left, second, end,
                                     right_prefix, lane);
  sg_effect_operand_bytes_t right = helper_file_lane_field(
      graph, clause, second, right_prefix, lane, &right_key);
  if (!left.data || !right.data)
    return FACT_UNKNOWN;
  size_t parent = lexical_parent_span(left.data, left.length);
  return parent && parent == lexical_parent_span(right.data, right.length) &&
                 !memcmp(left.data, right.data, parent) &&
                 !equal_operand_bytes(left, right) &&
                 (!clause->path ||
                  path_in_lexical_tree(left.data, left.length, clause->path,
                                       clause->path_length))
             ? FACT_YES
             : FACT_NO;
}

/* A selected delimiter result already points to the first data field.
 * Advance from that field, not by scanning the option prefix a second time.
 * An exhausted data window never moves the caller to another delimiter. */
static SHELL_NONNULL(1, 3) fact_truth_t
    advance_data_window_field(const unsigned char *end, size_t offset,
                              shell_netstring_view_t *field) {
  shell_netstring_view_t previous = {0};
  if (!offset || framed_operand_view((const char *)field->record,
                                     (size_t)(end - field->record), offset,
                                     field, &previous))
    return FACT_YES;
  return previous.record && previous.record + previous.record_length == end
             ? FACT_NO
             : FACT_UNKNOWN;
}

/* An empty boundary is useful only to source-span consumers; they supply
 * a zero-initialized field_index. Scalar consumers still need a field. */
static SHELL_NONNULL(1, 2, 5) fact_truth_t
    locate_helper_field(const sg_effect_operand_model_t *model,
                        const shell_netstring_view_t *head, size_t length,
                        size_t position, shell_netstring_view_t *out,
                        size_t *field_index, bool empty_boundary) {
  shell_netstring_view_t previous = {0};
  bool positional_end = empty_boundary && !model->helper_data_marker.length;
  if (!framed_operand_view((const char *)head->record, length, position, out,
                           positional_end ? &previous : NULL)) {
    if (previous.record &&
        previous.record + previous.record_length == head->record + length) {
      *field_index = position;
      return FACT_NO;
    }
    return FACT_UNKNOWN;
  }
  if (!model->helper_data_marker.length) {
    if (field_index)
      *field_index = position;
    return FACT_YES;
  }
  /* A marked scan publishes an index only on a real boundary, even
   * when the delimiter is last. Its scan start is not a data index. */
  sg_effect_operand_model_t inner = {
      .window_value_options = model->helper_data_value_options,
      .setting_stop_at_operand = model->helper_data_stop_at_operand,
      .window_positional_data = model->helper_data_positional,
      .window_stop_at_double_dash = model->helper_data_stop_at_double_dash,
      .window_short_option_clusters = model->helper_data_short_option_clusters,
  };
  const unsigned char *end = head->record + length;
  fact_truth_t found =
      scan_option_window(&inner, out->record, (size_t)(end - out->record),
                         position, out, model->helper_data_marker, field_index);
  size_t offset = model->helper_data_window_offset;
  if (found != FACT_YES)
    return empty_boundary && offset && *field_index ? FACT_UNKNOWN : found;
  fact_truth_t advanced = advance_data_window_field(end, offset, out);
  if (advanced != FACT_YES && (advanced != FACT_NO || !empty_boundary))
    return FACT_UNKNOWN;
  if (field_index)
    *field_index += offset;
  return advanced;
}

/* The caller already proved the exact helper suffix. Preserve ABSENT
 * separately from a missing value so only true absence enables fallback. */
static SHELL_NONNULL(1, 2) setting_evidence_t
    helper_setting_evidence(const sg_effect_clause_t *clause,
                            const shell_netstring_view_t *head, size_t length) {
  sg_effect_operand_model_t inner =
      normalized_helper_setting(clause->operand_model);
  sg_effect_clause_t setting = *clause;
  setting.kind = helper_setting_projection_kind(clause);
  setting.operand_model = &inner;
  return scan_explicit_setting(&setting, head->record + head->record_length,
                               length - head->record_length);
}

static SHELL_NONNULL(1, 2, 3, 4) setting_evidence_t
    framed_helper_setting(const sg_effect_clause_t *clause,
                          const unsigned char *argv,
                          const effect_argv_cursor_t *cursor,
                          sg_error_t *error) {
  const sg_effect_operand_model_t *model = clause->operand_model;
  shell_netstring_view_t field;
  bool known = model->helper_window_marker.length
                   ? setting_wrapper_window_tail(model, argv, cursor, &field,
                                                 NULL) == FACT_YES
                   : framed_modeled_tail(model, argv, cursor, &field, NULL);
  if (!known || !field.payload_length)
    return SETTING_UNPROVED;
  size_t length = cursor->used - (size_t)(field.record - argv);
  fact_truth_t peer =
      match_effect_argv(clause->peer_policy, field.record, length, error);
  return peer == FACT_YES  ? helper_setting_evidence(clause, &field, length)
         : peer == FACT_NO ? SETTING_WRONG_HELPER
                           : SETTING_UNPROVED;
}

/* The helper has already passed its own exact argv policy. Use the same
 * option scanner that places other helper roles, then follow source-word
 * spans in the full frame. Do not count wrapper-only expansions or let a
 * recognized glob supply the helper spelling itself. */
static SHELL_NONNULL(1, 2, 4, 5, 6) fact_truth_t
    helper_glob_window_test(const sg_effect_clause_t *clause,
                            const shell_netstring_view_t *head, size_t length,
                            const shell_dep_node_t *node,
                            command_subject_index_t *subjects,
                            operand_storage_t *storage, size_t head_index,
                            bool proved_helper_only, size_t argv_fields) {
  const sg_effect_operand_model_t *model = clause->operand_model;
  shell_netstring_view_t first;
  size_t data_start = 0;
  fact_truth_t window =
      locate_helper_field(model, head, length, clause->helper_path_argument,
                          &first, &data_start, true);
  if (window != FACT_YES && (window != FACT_NO || !data_start))
    return proved_helper_only ? FACT_UNKNOWN : window;
  data_start += head_index;
  size_t footer = clause->source_footer_fields;
  if (footer > argv_fields - data_start)
    return FACT_UNKNOWN;
  source_data_span_t data = {data_start, argv_fields - footer};
  setting_test_t source = {.kind = SETTING_SET,
                           .bytes = model->source_spelling};
  setting_test_t fallback = {.kind = SETTING_SET,
                             .bytes = model->literal_fallback};
  size_t at = 1;
  bool seen = false;
  bool exact = clause->helper_glob_source_word || clause->marked_field_from_end;
  size_t target = logical_operand_slot(node->cmd.token_count,
                                       clause->helper_glob_source_word,
                                       clause->marked_field_from_end);
  bool count = helper_field_cardinality(clause->kind);
  bool each = clause->kind == SG_EFFECT_COMMAND_HELPER_EACH_SOURCE_WORD_FIELDS;
  source_field_count_t fields = {0};
  fact_truth_t all = FACT_YES;
  for (uint32_t t = 1; t < node->cmd.token_count; t++) {
    const shell_dep_word_value_t *value =
        shell_command_argument_value(node, subjects->arguments, t);
    size_t next = at + shell_command_certified_field_count(value);
    sg_effect_operand_bytes_t spelling = {node->cmd.tokens[t],
                                          node->cmd.token_lens[t]};
    bool selected = exact ? t == target : next > head_index;
    if (selected && compare_setting_value(spelling, source) == FACT_YES) {
      /* An explicit source occurrence outside the selected helper tail,
       * or any selected span crossing its boundary, cannot satisfy it. */
      if (!source_span_in_data(data, at, next - at))
        return FACT_NO;
      seen = true;
      fact_truth_t grade;
      if (count) {
        source_field_count_t contribution =
            source_word_cardinality(&node->cmd, t, fallback, storage, value,
                                    clause->count_only_pathname_matches);
        if (!each) {
          fields.lower += contribution.lower;
          fields.upper += contribution.upper;
          at = next;
          continue;
        }
        grade = source_field_count_grade(clause, contribution);
      } else {
        grade =
            source_word_fallback_free(&node->cmd, t, fallback, storage, value,
                                      clause->source_require_pathname_evidence);
      }
      if (grade == FACT_NO)
        return FACT_NO;
      if (grade == FACT_UNKNOWN)
        all = FACT_UNKNOWN;
    }
    at = next;
  }
  if (!seen)
    return clause->helper_require_source_occurrence ? FACT_NO : FACT_UNKNOWN;
  return count && !each ? source_field_count_grade(clause, fields) : all;
}

/* A requested absolute helper pathname requires no directory contract.
 * Relative requests borrow the invocation's covered lexical directory only
 * if the admitted wrapper/helper form explicitly supplies that contract. */
static SHELL_NONNULL(1, 2, 3, 5) fact_truth_t
    helper_file_tree_lane(const shell_dep_graph_t *graph,
                          const sg_effect_clause_t *clause, const char *path,
                          size_t length, const sg_effect_operand_bytes_t *roots,
                          size_t root_count, uint32_t cwd_offset,
                          bool cwd_absolute) {
  effect_file_key_t key;
  sg_effect_operand_bytes_t projected = helper_file_lane_path(
      graph, clause, (sg_effect_operand_bytes_t){path, length},
      (sg_effect_operand_bytes_t){0},
      (helper_path_lane_t){cwd_offset, cwd_absolute}, &key);
  if (!projected.data)
    return FACT_UNKNOWN;
  bool member = path_in_root_union(projected.data, projected.length, roots,
                                   root_count, clause->path_tail_strict,
                                   clause->maximum_path_tail_depth);
  bool outside =
      clause->kind == SG_EFFECT_COMMAND_HELPER_FILE_TAIL_OUTSIDE_TREES;
  return member != outside ? FACT_YES : FACT_NO;
}

/* A helper command policy must admit the exact logical suffix before any
 * selected operand bears its declared role. The default admits only canonical
 * absolute filenames because helper CWD is not inferred from wrapper argv. */
static SHELL_NONNULL(1, 2, 3, 5, 6, 7) fact_truth_t
    helper_argument_test(const sg_effect_clause_t *clause,
                         const shell_netstring_view_t *head, sg_error_t *error,
                         size_t tail_length, const shell_dep_node_t *node,
                         command_subject_index_t *subjects,
                         operand_storage_t *storage, size_t head_index,
                         bool proved_helper_only, size_t argv_fields) {
  if (!head->payload_length)
    return proved_helper_only ? FACT_UNKNOWN : FACT_NO;
  fact_truth_t policy =
      match_effect_argv(clause->peer_policy, head->record, tail_length, error);
  if (policy != FACT_YES)
    return proved_helper_only ? FACT_UNKNOWN : policy;
  if (clause->kind == SG_EFFECT_COMMAND_HELPER_WRAPPER_DESCRIPTOR_ROUTES) {
    unsigned fd = clause->wrapper_route_descriptor;
    return fd ? launch_routes_allowed(node->cmd.launch_output_modes[fd - 1u],
                                      clause->allowed_wrapper_routes,
                                      SHELL_DEP_LAUNCH_WRITE_UNKNOWN)
              : launch_stdin_allowed(node->cmd.launch_stdin_routes,
                                     clause->allowed_wrapper_routes);
  }
  if (clause->kind == SG_EFFECT_COMMAND_HELPER_WRAPPER_STDIO_FILE_IN_TREE) {
    unsigned fd = clause->wrapper_route_descriptor;
    unsigned modes = clause->allowed_wrapper_routes;
    uint8_t nonfile = clause->allowed_wrapper_nonfile_routes;
    sg_effect_clause_t binding = *clause;
    if (nonfile && !fd) {
      binding.kind = SG_EFFECT_COMMAND_STDIN_FILE_IN_TREE_OR_ROUTES;
      binding.allowed_stdin_routes = nonfile;
    } else if (nonfile) {
      binding.kind = SG_EFFECT_COMMAND_OUTPUT_FILE_MODE_IN_TREE_OR_ROUTES;
      binding.output_descriptor = (uint16_t)fd;
      binding.scoped_output_file_modes =
          modes ? modes : SHELL_DEP_LAUNCH_WRITE_FILE;
      binding.allowed_nonfile_output_routes = nonfile;
    } else {
      binding.kind = !fd     ? SG_EFFECT_COMMAND_STDIN_FILE_IN_TREE
                     : modes ? SG_EFFECT_COMMAND_OUTPUT_FILE_MODE_IN_TREE
                             : SG_EFFECT_COMMAND_OUTPUT_FILE_IN_TREE;
      binding.output_descriptor = (uint16_t)fd;
      binding.required_output_file_modes = (uint16_t)modes;
    }
    return property_test(subjects->graph, &binding,
                         (uint32_t)(node - subjects->graph->nodes),
                         subjects->document_keys);
  }
  if (clause->kind == SG_EFFECT_COMMAND_HELPER_WRAPPER_AUX_LACKS_FILE_IN_TREE) {
    sg_effect_clause_t binding = *clause;
    binding.kind = SG_EFFECT_AUX_FD_LACKS_FILE_IN_TREE;
    return launch_file_test(subjects->graph, &node->cmd, &binding,
                            subjects->document_keys);
  }
  if (helper_glob_kind(clause->kind))
    return helper_glob_window_test(clause, head, tail_length, node, subjects,
                                   storage, head_index, proved_helper_only,
                                   argv_fields);
  if (helper_last_setting_kind(clause->kind))
    return setting_satisfies(
        helper_setting_evidence(clause, head, tail_length));
  bool marked_field =
      clause->kind == SG_EFFECT_COMMAND_HELPER_ARG_IN_MARKED_TAIL;
  if (marked_field ||
      clause->kind == SG_EFFECT_COMMAND_HELPER_DATA_TAIL_NO_PREFIX) {
    shell_netstring_view_t field;
    size_t index;
    fact_truth_t located = locate_helper_field(
        clause->operand_model, head, tail_length, clause->helper_value_argument,
        &field, &index, false);
    if (located != FACT_YES)
      return proved_helper_only ? FACT_UNKNOWN : located;
    if (marked_field) {
      size_t target = clause->helper_marked_field_argument;
      return target >= index &&
                     framed_operand_view(
                         (const char *)field.record,
                         tail_length - (size_t)(field.record - head->record),
                         target - index, &field, NULL)
                 ? FACT_YES
                 : FACT_NO;
    }
    return framed_prefix_test(
        field.record, tail_length - (size_t)(field.record - head->record),
        clause->operand_model->helper_value_prefix);
  }
  if (helper_origin_kind(clause->kind)) {
    const sg_effect_operand_model_t *model = clause->operand_model;
    prepare_origin_model(subjects->source_references, model, subjects->graph);
    sg_effect_operand_model_t location = *model;
    location.from_end = false;
    size_t position = clause->helper_value_argument;
    if (model->helper_data_marker.length) {
      shell_netstring_view_t field;
      fact_truth_t located = locate_helper_field(
          model, head, tail_length, position, &field, &position, false);
      if (located != FACT_YES)
        return proved_helper_only ? FACT_UNKNOWN : located;
    }
    location.argument = (uint32_t)(head_index + position);
    operand_selection_t selected = {0};
    select_certified_operand(node, &location, subjects->arguments,
                             storage->data, sizeof storage->data, &selected,
                             (sg_effect_operand_bytes_t){0}, true, 0);
    bool prove_nonliteral =
        proved_helper_only && helper_literal_origin_kind(clause->kind);
    if (clause->helper_value_argument && !helper_tail_origin_kind(clause->kind))
      return origin_word_proof(node, selected.source_token, clause, subjects,
                               error, prove_nonliteral, selected.source_field,
                               false);
    return origin_tail_proof(node, selected.source_token, clause, subjects,
                             error, prove_nonliteral, selected.source_field);
  }
  if (helper_executable_kind(clause->kind)) {
    const char *path = (const char *)head->payload;
    size_t length = head->payload_length;
    if (!length || path[0] != '/')
      return FACT_NO;
    if (clause->kind == SG_EFFECT_COMMAND_HELPER_EXECUTABLE_IS) {
      effect_file_key_t key;
      if (!absolute_lexical_operand_key(
              subjects->graph, (sg_effect_operand_bytes_t){path, length}, &key))
        return FACT_UNKNOWN;
      return key.length == clause->path_length &&
                     !memcmp(key.bytes, clause->path, key.length)
                 ? FACT_YES
                 : FACT_NO;
    }
    if (!valid_path_components(path, length, true))
      return FACT_UNKNOWN;
    return path_in_lexical_tree(path, length, clause->path, clause->path_length)
               ? FACT_YES
               : FACT_NO;
  }
  const sg_effect_operand_model_t *model = clause->operand_model;
  bool pair = helper_path_pair_kind(clause->kind);
  shell_netstring_view_t field, other;
  if (pair && !framed_operand_view((const char *)head->record, tail_length,
                                   clause->helper_path_argument, &field, NULL))
    return FACT_UNKNOWN;
  fact_truth_t located = locate_helper_field(
      model, head, tail_length,
      pair ? clause->helper_second_path_argument : clause->helper_path_argument,
      pair ? &other : &field, NULL, false);
  if (located != FACT_YES)
    return proved_helper_only ? FACT_UNKNOWN : located;
  if (pair) {
    const shell_dep_cmd_t *cmd = &node->cmd;
    uint16_t alternate =
        model->helper_file_relative_to_invocation ? cmd->cwd_alternate : 0u;
    const unsigned char *end = head->record + tail_length;
    fact_truth_t first = helper_path_relation_lane(
        subjects->graph, clause, &field, &other, end,
        (helper_path_lane_t){cmd->cwd_offset,
                             (cmd->cwd_known && cmd->cwd_absolute) ||
                                 alternate});
    if (!alternate || first == FACT_UNKNOWN)
      return first;
    return helper_path_relation_lane(
               subjects->graph, clause, &field, &other, end,
               (helper_path_lane_t){alternate - 1u, true}) == first
               ? first
               : FACT_UNKNOWN;
  }
  if (helper_typed_value_kind(clause->kind)) {
    sg_effect_operand_bytes_t prefix =
        clause->operand_model->helper_value_prefix;
    const char *value = (const char *)field.payload;
    if (field.payload_length <= prefix.length ||
        (prefix.length && !operand_prefix(value, field.payload_length, prefix)))
      return FACT_UNKNOWN;
    if (clause->kind == SG_EFFECT_COMMAND_HELPER_OCTAL_MODE_MASK)
      return octal_mode_test(
          value + prefix.length, field.payload_length - prefix.length,
          clause->required_mode_bits, clause->allowed_mode_bits);
    if (clause->kind == SG_EFFECT_COMMAND_HELPER_DESTINATION_IS)
      return equal_operand_bytes(
                 (sg_effect_operand_bytes_t){value + prefix.length,
                                             field.payload_length -
                                                 prefix.length},
                 (sg_effect_operand_bytes_t){clause->destination,
                                             clause->destination_length})
                 ? FACT_YES
                 : FACT_NO;
    return decimal_quantity_test(
        value + prefix.length, field.payload_length - prefix.length,
        clause->minimum_decimal, clause->maximum_decimal, model->decimal_units,
        model->maximum_fraction_digits, model->decimal_unbounded_values);
  }
  shell_netstring_iter_t iter;
  shell_netstring_iter_init(
      &iter, field.record + field.record_length,
      tail_length -
          (size_t)(field.record + field.record_length - head->record));
  sg_effect_operand_bytes_t roots[EFFECT_PATH_ROOT_LIMIT] = {
      {clause->path, clause->path_length}};
  size_t root_count =
      helper_file_root_union(clause->kind)
          ? read_framed_path_roots(clause->path, clause->path_length, roots)
          : 1;
  const sg_effect_operand_model_t *request = clause->operand_model;
  const shell_dep_cmd_t *cmd = &node->cmd;
  sg_effect_operand_bytes_t prefix = request->helper_path_prefix;
  uint16_t alternate =
      request->helper_file_relative_to_invocation ? cmd->cwd_alternate : 0;
  unsigned lanes = alternate ? 2 : 1;
  fact_truth_t proof[2] = {FACT_YES, FACT_YES};
  do {
    const char *path = (const char *)field.payload;
    bool valid =
        field.payload_length > prefix.length &&
        (!prefix.length || operand_prefix(path, field.payload_length, prefix));
    for (unsigned lane = 0; lane < lanes; lane++) {
      if (proof[lane] == FACT_NO)
        continue;
      fact_truth_t grade =
          valid ? helper_file_tree_lane(
                      subjects->graph, clause, path + prefix.length,
                      field.payload_length - prefix.length, roots, root_count,
                      lane ? alternate - 1u : cmd->cwd_offset,
                      cmd->cwd_absolute || alternate)
                : FACT_UNKNOWN;
      if (grade < proof[lane])
        proof[lane] = grade;
    }
    if (clause->kind == SG_EFFECT_COMMAND_HELPER_FILE_IN_TREE ||
        (proof[0] == FACT_NO && (lanes == 1 || proof[1] == FACT_NO)))
      break;
  } while (shell_netstring_iter_next(&iter, &field) == SHELL_NETSTRING_OK);
  return lanes == 1 || proof[0] == proof[1] ? proof[0] : FACT_UNKNOWN;
}

/* Membership and a failed requirement use the same tail projection.
 * A missing boundary can fail an obligation, but cannot exclude a scope. */
static SHELL_NONNULL(1, 2, 3, 5) fact_truth_t
    framed_argv_tail_membership(const sg_effect_clause_t *clause,
                                const unsigned char *argv,
                                const effect_argv_cursor_t *cursor,
                                bool as_scope, sg_error_t *error) {
  const sg_effect_operand_model_t *model = clause->operand_model;
  sg_effect_operand_bytes_t marker = {clause->argument_marker,
                                      clause->argument_marker_length};
  shell_netstring_view_t field;
  fact_truth_t located =
      marker.length
          ? option_window_tail(model, argv, cursor, &field, marker, NULL)
      : framed_modeled_tail(model, argv, cursor, &field, NULL) ? FACT_YES
                                                               : FACT_UNKNOWN;
  if (located != FACT_YES)
    return as_scope ? FACT_UNKNOWN : located;
  if (!field.payload_length)
    return as_scope || !marker.length ? FACT_UNKNOWN : FACT_NO;
  return match_effect_argv(clause->peer_policy, field.record,
                           cursor->used - (size_t)(field.record - argv), error);
}

static SHELL_NONNULL(1, 2, 3, 4, 5) fact_truth_t
    declared_helper_scope(const shell_dep_node_t *node,
                          const sg_effect_clause_t *clause,
                          operand_storage_t *storage, sg_error_t *error,
                          command_subject_index_t *subjects) {
  const sg_effect_operand_model_t *model = clause->operand_model;
  unsigned char argv[EFFECT_ARGV_CAPACITY];
  effect_argv_cursor_t cursor = {0};
  effect_argv_scope_t scope =
      frame_modeled_argv(node, model, storage, subjects, argv, &cursor);
  if (scope != EFFECT_ARGV_EXACT)
    return scope == EFFECT_ARGV_OUTSIDE ? FACT_NO : FACT_UNKNOWN;
  if (framed_command_test(node, model->shape_policy, argv, cursor.used,
                          subjects, error) != FACT_YES)
    return FACT_UNKNOWN;
  return framed_argv_tail_membership(clause, argv, &cursor, true, error);
}

/* A helper filter selects its wrapper command, not the helper's execution.
 * Grade both independent policy subjects against the same modeled argv. */
static SHELL_NONNULL(1, 2, 3, 4, 5) fact_truth_t
    selected_wrapper_subject(const shell_dep_node_t *node,
                             const sg_effect_clause_t *clause,
                             operand_storage_t *storage,
                             command_subject_index_t *subjects,
                             sg_error_t *error) {
  fact_truth_t owner =
      memoized_command_test(subjects, node, clause->owner_policy, error);
  if (owner == FACT_NO || *error != SG_OK || !pipeline_helper_selector(clause))
    return owner;

  fact_truth_t helper =
      declared_helper_scope(node, clause, storage, error, subjects);
  return owner < helper ? owner : helper;
}

static SHELL_NONNULL(1, 2, 3, 4, 5) fact_truth_t
    framed_argv_requirement(const shell_dep_node_t *node,
                            const sg_effect_clause_t *clause,
                            operand_storage_t *storage, sg_error_t *error,
                            command_subject_index_t *subjects,
                            bool proved_helper_only, unsigned maximum_depth) {
  const sg_effect_operand_model_t *model = clause->operand_model;
  unsigned char argv[EFFECT_ARGV_CAPACITY];
  effect_argv_cursor_t cursor = {0};
  effect_argv_scope_t scope =
      frame_modeled_argv(node, model, storage, subjects, argv, &cursor);
  if (scope == EFFECT_ARGV_OUTSIDE)
    return FACT_NO;
  if (scope == EFFECT_ARGV_UNPROVED_SCOPE)
    return operand_requirement_violation(node, clause, SHAPE_UNPROVED,
                                         FACT_UNKNOWN, error, subjects);
  if (scope == EFFECT_ARGV_INEXACT)
    return FACT_UNKNOWN;
  fact_truth_t shape = framed_command_test(node, model->shape_policy, argv,
                                           cursor.used, subjects, error);
  if (*error != SG_OK)
    return FACT_UNKNOWN;
  fact_truth_t proof = FACT_UNKNOWN;
  bool helper_arguments = helper_argument_kind(clause->kind);
  sg_effect_operand_bytes_t marker =
      helper_arguments || scoped_path_tail_kind(clause->kind)
          ? model->helper_window_marker
          : (sg_effect_operand_bytes_t){clause->argument_marker,
                                        clause->argument_marker_length};
  bool marked_helper = helper_arguments && marker.length;
  bool marked_prefix =
      clause->kind == SG_EFFECT_COMMAND_ARG_TAIL_NO_PREFIX && marker.length;
  bool marked_path = scoped_path_tail_kind(clause->kind) && marker.length;
  if (shape == FACT_YES && clause->kind == SG_EFFECT_COMMAND_ARGV_TAIL) {
    proof = framed_argv_tail_membership(clause, argv, &cursor, false, error);
  } else if (shape == FACT_YES &&
             (marked_data_kind(clause->kind) || marked_helper ||
              marked_prefix || marked_path)) {
    shell_netstring_view_t first;
    size_t index = 0;
    if (marked_prefix) {
      sg_effect_operand_model_t layout = *model;
      layout.operand_prefix = (sg_effect_operand_bytes_t){0};
      proof =
          option_window_tail(&layout, argv, &cursor, &first, marker, &index);
      if (proof == FACT_YES) {
        const unsigned char *end = argv + cursor.used;
        proof =
            advance_data_window_field(end, model->data_window_offset, &first) ==
                    FACT_YES
                ? framed_prefix_test(first.record, (size_t)(end - first.record),
                                     model->operand_prefix)
                : FACT_UNKNOWN;
      } else if (proof == FACT_NO && index == cursor.fields) {
        /* Only the zero offset denotes the proved empty whole suffix. */
        proof = model->data_window_offset ? FACT_UNKNOWN : FACT_YES;
      }
    } else {
      proof = helper_last_setting_kind(clause->kind)
                  ? setting_wrapper_window_tail(model, argv, &cursor, &first,
                                                &index)
                  : option_window_tail(model, argv, &cursor, &first, marker,
                                       &index);
      if (proved_helper_only && proof != FACT_YES)
        proof = FACT_UNKNOWN;
      if (proof == FACT_YES &&
          clause->kind == SG_EFFECT_COMMAND_ARG_IN_MARKED_TAIL) {
        size_t target =
            logical_operand_slot(cursor.fields, clause->marked_field_argument,
                                 clause->marked_field_from_end);
        if (target < index)
          proof = FACT_NO;
      }
      if (proof == FACT_YES && marked_path)
        proof =
            scoped_path_tail_test(subjects->graph, &node->cmd, clause, &first,
                                  cursor.used - (size_t)(first.record - argv));
      if (proof == FACT_YES && marked_helper) {
        size_t tail = cursor.used - (size_t)(first.record - argv);
        proof = helper_argument_test(clause, &first, error, tail, node,
                                     subjects, storage, index,
                                     proved_helper_only, cursor.fields);
      }
    }
  } else if (shape == FACT_YES &&
             clause->kind == SG_EFFECT_COMMAND_ARG_TAIL_NO_PREFIX) {
    proof = tail_prefix_test(model, argv, &cursor);
  } else if (shape == FACT_YES) {
    shell_netstring_view_t field, root;
    bool workspace = clause->kind == SG_EFFECT_COMMAND_FILE_TAIL;
    bool data_tail = clause->kind == SG_EFFECT_COMMAND_ARG_TAIL_IS_DATA;
    bool have_tail;
    if (workspace && model->path_window_marker.length) {
      /* The root's declared position precedes the option window, not
       * the delimiter. A marker-shaped option value is not a boundary. */
      have_tail =
          framed_operand_view((const char *)argv, cursor.used,
                              model->argument - 1u, &root, NULL) &&
          option_window_tail(model, argv, &cursor, &field,
                             model->path_window_marker, NULL) == FACT_YES;
    } else {
      have_tail = framed_modeled_tail(model, argv, &cursor, &field,
                                      workspace || data_tail ? &root : NULL);
    }
    if (have_tail) {
      size_t tail = cursor.used - (size_t)(field.record - argv);
      if (workspace)
        proof = workspace_tail_test(subjects->graph, &node->cmd, &root, &field,
                                    tail, maximum_depth);
      else if (data_tail)
        proof = same_operand_word(
                    root.payload, root.payload_length,
                    (sg_effect_operand_bytes_t){clause->argument_marker,
                                                clause->argument_marker_length})
                    ? FACT_YES
                    : FACT_NO;
      else if (scoped_path_tail_kind(clause->kind))
        proof = scoped_path_tail_test(subjects->graph, &node->cmd, clause,
                                      &field, tail);
      else if (helper_argument_kind(clause->kind)) {
        proof = helper_argument_test(
            clause, &field, error, tail, node, subjects, storage,
            operand_slot_for_width(model, cursor.fields), proved_helper_only,
            cursor.fields);
      }
    }
  }
  if (*error != SG_OK || proof == FACT_YES)
    return FACT_NO;
  fact_truth_t subject =
      clause->owner_policy == model->shape_policy
          ? shape
          : framed_command_test(node, clause->owner_policy, argv, cursor.used,
                                subjects, error);
  return requirement_violation(subject, proof);
}

typedef enum {
  ARGV_PROPERTY_REQUIREMENT,
  ARGV_PROPERTY_PROOF_ONLY,
  ARGV_PROPERTY_SCOPE,
} argv_property_query_t;

typedef struct {
  const sg_effect_clause_t *clause;
  uint8_t truth[SHELL_DEP_MAX_NODES];
  argv_property_query_t query;
} argv_property_memo_t;

static SHELL_NONNULL(1,
                     2) bool same_argv_property(const sg_effect_clause_t *a,
                                                const sg_effect_clause_t *b) {
  if (a == b)
    return true;
  if (a->kind != b->kind || a->owner_policy != b->owner_policy ||
      !equal_operand_model(a->operand_model, b->operand_model))
    return false;
  if (a->kind == SG_EFFECT_COMMAND_HELPER_WRAPPER_DESCRIPTOR_ROUTES)
    return a->peer_policy == b->peer_policy &&
           a->wrapper_route_descriptor == b->wrapper_route_descriptor &&
           a->allowed_wrapper_routes == b->allowed_wrapper_routes;
  if (a->kind == SG_EFFECT_COMMAND_HELPER_WRAPPER_STDIO_FILE_IN_TREE)
    return a->peer_policy == b->peer_policy &&
           a->wrapper_route_descriptor == b->wrapper_route_descriptor &&
           a->allowed_wrapper_routes == b->allowed_wrapper_routes &&
           a->allowed_wrapper_nonfile_routes ==
               b->allowed_wrapper_nonfile_routes &&
           a->launch_root_union == b->launch_root_union &&
           a->scope_path_at_command_cwd == b->scope_path_at_command_cwd &&
           equal_operand_bytes(
               (sg_effect_operand_bytes_t){a->path, a->path_length},
               (sg_effect_operand_bytes_t){b->path, b->path_length});
  if (a->kind == SG_EFFECT_COMMAND_HELPER_WRAPPER_AUX_LACKS_FILE_IN_TREE)
    return a->peer_policy == b->peer_policy &&
           a->auxiliary_descriptor == b->auxiliary_descriptor &&
           a->auxiliary_open_modes == b->auxiliary_open_modes &&
           equal_operand_bytes(
               (sg_effect_operand_bytes_t){a->path, a->path_length},
               (sg_effect_operand_bytes_t){b->path, b->path_length});
  if (a->kind == SG_EFFECT_COMMAND_HELPER_ARG_IN_MARKED_TAIL)
    return a->peer_policy == b->peer_policy &&
           a->helper_value_argument == b->helper_value_argument &&
           a->helper_marked_field_argument == b->helper_marked_field_argument;
  if (a->kind == SG_EFFECT_COMMAND_HELPER_DATA_TAIL_NO_PREFIX)
    return a->peer_policy == b->peer_policy &&
           a->helper_value_argument == b->helper_value_argument;
  if (a->kind == SG_EFFECT_COMMAND_HELPER_DECIMAL_IN_RANGE)
    return a->peer_policy == b->peer_policy &&
           a->helper_value_argument == b->helper_value_argument &&
           a->minimum_decimal == b->minimum_decimal &&
           a->maximum_decimal == b->maximum_decimal;
  if (a->kind == SG_EFFECT_COMMAND_HELPER_OCTAL_MODE_MASK)
    return a->peer_policy == b->peer_policy &&
           a->helper_value_argument == b->helper_value_argument &&
           a->required_mode_bits == b->required_mode_bits &&
           a->allowed_mode_bits == b->allowed_mode_bits;
  if (a->kind == SG_EFFECT_COMMAND_HELPER_DESTINATION_IS)
    return a->peer_policy == b->peer_policy &&
           a->helper_value_argument == b->helper_value_argument &&
           equal_operand_bytes(
               (sg_effect_operand_bytes_t){a->destination,
                                           a->destination_length},
               (sg_effect_operand_bytes_t){b->destination,
                                           b->destination_length});
  if (a->kind == SG_EFFECT_COMMAND_HELPER_LAST_MARKER_IS)
    return a->peer_policy == b->peer_policy;
  if (a->kind == SG_EFFECT_COMMAND_HELPER_LAST_OPTION_IN_SET)
    return a->peer_policy == b->peer_policy &&
           equal_operand_bytes(
               (sg_effect_operand_bytes_t){a->setting_value,
                                           a->setting_value_length},
               (sg_effect_operand_bytes_t){b->setting_value,
                                           b->setting_value_length});
  if (a->kind == SG_EFFECT_COMMAND_HELPER_LAST_OPTION_DECIMAL_RANGE)
    return a->peer_policy == b->peer_policy &&
           a->minimum_decimal == b->minimum_decimal &&
           a->maximum_decimal == b->maximum_decimal;
  if (helper_glob_kind(a->kind))
    return a->peer_policy == b->peer_policy &&
           a->helper_path_argument == b->helper_path_argument &&
           a->helper_glob_source_word == b->helper_glob_source_word &&
           a->helper_glob_footer_fields == b->helper_glob_footer_fields &&
           a->source_require_pathname_evidence ==
               b->source_require_pathname_evidence &&
           a->helper_require_source_occurrence ==
               b->helper_require_source_occurrence &&
           a->helper_source_positional_tail ==
               b->helper_source_positional_tail &&
           a->marked_field_from_end == b->marked_field_from_end &&
           (!helper_field_cardinality(a->kind) ||
            (a->minimum_fields == b->minimum_fields &&
             a->maximum_fields == b->maximum_fields &&
             a->count_only_pathname_matches == b->count_only_pathname_matches));
  if (helper_path_kind(a->kind) || helper_executable_kind(a->kind))
    return a->peer_policy == b->peer_policy &&
           a->path_tail_strict == b->path_tail_strict &&
           a->maximum_path_tail_depth == b->maximum_path_tail_depth &&
           a->helper_path_argument == b->helper_path_argument &&
           (!helper_path_pair_kind(a->kind) ||
            a->helper_second_path_argument == b->helper_second_path_argument) &&
           equal_operand_bytes(
               (sg_effect_operand_bytes_t){a->path, a->path_length},
               (sg_effect_operand_bytes_t){b->path, b->path_length});
  if (pipeline_helper_selector(a))
    return a->peer_policy == b->peer_policy &&
           equal_operand_bytes(
               (sg_effect_operand_bytes_t){a->argument_marker,
                                           a->argument_marker_length},
               (sg_effect_operand_bytes_t){b->argument_marker,
                                           b->argument_marker_length});
  if (scoped_path_tail_kind(a->kind))
    return a->path_tail_strict == b->path_tail_strict &&
           a->maximum_path_tail_depth == b->maximum_path_tail_depth &&
           equal_operand_bytes(
               (sg_effect_operand_bytes_t){a->path, a->path_length},
               (sg_effect_operand_bytes_t){b->path, b->path_length});
  if (literal_source_kind(a->kind))
    return !helper_literal_origin_kind(a->kind) ||
           (a->peer_policy == b->peer_policy &&
            a->helper_value_argument == b->helper_value_argument);
  if (protected_parameter_kind(a->kind))
    return (!helper_origin_kind(a->kind) ||
            (a->peer_policy == b->peer_policy &&
             a->helper_value_argument == b->helper_value_argument)) &&
           equal_operand_bytes(
               (sg_effect_operand_bytes_t){a->protected_parameter,
                                           a->protected_parameter_length},
               (sg_effect_operand_bytes_t){b->protected_parameter,
                                           b->protected_parameter_length});
  if (a->kind == SG_EFFECT_COMMAND_OCTAL_MODE_MASK)
    return a->required_mode_bits == b->required_mode_bits &&
           a->allowed_mode_bits == b->allowed_mode_bits;
  if (a->kind == SG_EFFECT_COMMAND_DECIMAL_IN_RANGE)
    return a->minimum_decimal == b->minimum_decimal &&
           a->maximum_decimal == b->maximum_decimal;
  if (source_field_bounds(a->kind))
    return a->minimum_fields == b->minimum_fields &&
           a->maximum_fields == b->maximum_fields &&
           a->count_only_pathname_matches == b->count_only_pathname_matches &&
           a->source_require_occurrence == b->source_require_occurrence &&
           a->source_require_pathname_evidence ==
               b->source_require_pathname_evidence &&
           a->source_footer_fields == b->source_footer_fields;
  if (a->kind == SG_EFFECT_COMMAND_ARG_IN_MARKED_TAIL &&
      (a->marked_field_argument != b->marked_field_argument ||
       a->marked_field_from_end != b->marked_field_from_end))
    return false;
  return equal_operand_bytes(
      (sg_effect_operand_bytes_t){a->argument_marker,
                                  a->argument_marker_length},
      (sg_effect_operand_bytes_t){b->argument_marker,
                                  b->argument_marker_length});
}

/* A positive selected scope is not the inverse of an out-of-scope
 * requirement. Keep those projections distinct in the one borrowed memo. */
static SHELL_NONNULL(1, 2) void prepare_argv_property_memo(
    argv_property_memo_t *memo, const sg_effect_clause_t *clause,
    argv_property_query_t query, uint16_t owners) {
  if (memo->clause && memo->query == query &&
      same_argv_property(memo->clause, clause))
    return;
  memo->query = query;
  memo->clause = clause;
  memset(memo->truth, EFFECT_SUBJECT_UNTESTED, owners);
}

static SHELL_NONNULL(1, 2, 3, 5, 6, 7) fact_truth_t
    memoized_declared_helper_scope(argv_property_memo_t *memo,
                                   const sg_effect_clause_t *clause,
                                   const shell_dep_node_t *node, uint32_t owner,
                                   operand_storage_t *storage,
                                   sg_error_t *error,
                                   command_subject_index_t *subjects) {
  prepare_argv_property_memo(memo, clause, ARGV_PROPERTY_SCOPE,
                             subjects->graph->node_count);
  if (memo->truth[owner] == EFFECT_SUBJECT_UNTESTED) {
    fact_truth_t scope =
        declared_helper_scope(node, clause, storage, error, subjects);
    if (*error != SG_OK)
      return scope;
    memo->truth[owner] = (uint8_t)scope;
  }
  return (fact_truth_t)memo->truth[owner];
}

/* NULL evidence means a possible subject remains unproved. An entirely
 * unobserved launch in a successful CFG index is not a subject. */
static SHELL_NONNULL(1, 2, 6, 7, 8, 9, 10, 11) sg_error_t
    eval_required_umask(const sg_effect_step_t *step,
                        const shell_dep_graph_t *graph,
                        const shell_flow_command_index_t *reachable,
                        const shell_flow_umask_index_t *umask,
                        const shell_flow_umask_cover_t *covers,
                        command_subject_index_t *subjects, uint32_t *visits,
                        sg_effect_result_t *best, int *rank, bool *decided,
                        argv_property_memo_t *memo) {
  const sg_effect_clause_t *clause = &step->rule.first;
  bool proof_only = step->rule.action == SG_EFFECT_DENY_IF;
  bool helper_scope = helper_launch_umask_scope_rule(&step->rule);
  operand_storage_t storage;
  sg_error_t error = SG_OK;
  uint32_t next = 0;
  for (;;) {
    uint32_t owner =
        next_effect_owner(reachable, graph->node_count, &next, visits);
    if (owner == EFFECT_OWNER_LIMIT)
      return SG_ERR_TRUNC;
    if (owner == EFFECT_OWNER_END)
      return SG_OK;
    const shell_dep_node_t *node = &graph->nodes[owner];
    if (node->type != SHELL_NODE_CMD ||
        node->cmd.kind != SHELL_COMMAND_SIMPLE || !node->cmd.token_count)
      continue;
    shell_flow_umask_bits_t bits =
        umask ? umask->launch[owner] : (shell_flow_umask_bits_t){0};
    shell_flow_umask_cover_t cover =
        covers ? covers[owner] : (shell_flow_umask_cover_t){0};
    if (!umask_can_contribute(bits, clause, cover, proof_only))
      continue;
    fact_truth_t subject =
        memoized_command_test(subjects, node, clause->owner_policy, &error);
    if (error != SG_OK)
      return error;
    if (subject == FACT_NO)
      continue;
    if (helper_scope) {
      fact_truth_t scope = memoized_declared_helper_scope(
          memo, &step->rule.second, node, owner, &storage, &error, subjects);
      if (error != SG_OK)
        return error;
      if (scope == FACT_NO || (proof_only && scope == FACT_UNKNOWN))
        continue;
      if (scope < subject)
        subject = scope;
    }
    fact_truth_t violation = umask_violation(bits, clause, cover, subject);
    consider(best, rank, step, violation, UINT32_MAX, UINT32_MAX, owner,
             UINT32_MAX);
    if (violation == FACT_YES) {
      *decided = true;
      return SG_OK;
    }
  }
}

static SHELL_NONNULL(1, 2, 3, 5, 6, 7) fact_truth_t
    memoized_argv_property(argv_property_memo_t *memo,
                           const sg_effect_clause_t *clause,
                           const shell_dep_node_t *node, uint32_t owner,
                           operand_storage_t *storage, sg_error_t *error,
                           command_subject_index_t *subjects, bool deny_if) {
  /* A wrong helper or missing marker can fail REQUIRE. DENY_IF needs
   * an admitted helper and a proved violation of its selected data rule. */
  bool proved_helper_only = deny_if && helper_proof_only_kind(clause->kind);
  bool prove_nonliteral = deny_if && literal_source_kind(clause->kind) &&
                          !helper_origin_kind(clause->kind);
  argv_property_query_t query = proved_helper_only || prove_nonliteral
                                    ? ARGV_PROPERTY_PROOF_ONLY
                                    : ARGV_PROPERTY_REQUIREMENT;
  prepare_argv_property_memo(memo, clause, query, subjects->graph->node_count);
  if (memo->truth[owner] == EFFECT_SUBJECT_UNTESTED) {
    fact_truth_t value;
    switch (clause->kind) {
    case SG_EFFECT_COMMAND_ARGV_TAIL:
    case SG_EFFECT_COMMAND_PATH_TAIL_IN_TREE:
    case SG_EFFECT_COMMAND_PATH_TAIL_IN_TREES:
    case SG_EFFECT_COMMAND_PATH_TAIL_OUTSIDE_TREES:
    case SG_EFFECT_COMMAND_PATH_TAIL_IN_CWD_TREE:
    case SG_EFFECT_COMMAND_ARG_TAIL_IS_DATA:
    case SG_EFFECT_COMMAND_ARG_TAIL_AFTER_MARKER:
    case SG_EFFECT_COMMAND_ARG_IN_MARKED_TAIL:
    case SG_EFFECT_COMMAND_ARG_TAIL_NO_PREFIX:
      value = framed_argv_requirement(node, clause, storage, error, subjects,
                                      proved_helper_only, 0);
      break;
    case SG_EFFECT_COMMAND_DECIMAL_IN_RANGE:
    case SG_EFFECT_COMMAND_OCTAL_MODE_MASK:
      value = modeled_value_requirement(node, clause, storage, error, subjects,
                                        NULL);
      break;
    case SG_EFFECT_COMMAND_WORD_FIELDS:
    case SG_EFFECT_COMMAND_SOURCE_TAIL_FIELDS:
    case SG_EFFECT_COMMAND_EACH_SOURCE_WORD_FIELDS:
    case SG_EFFECT_COMMAND_SOURCE_TAIL_NO_GLOB_FALLBACK:
      value =
          clause->operand_model->data_window_marker.length
              ? windowed_source_fields(node, clause, storage, error, subjects)
              : source_fields_requirement(node, clause, storage, error,
                                          subjects);
      break;
    case SG_EFFECT_COMMAND_ARG_SOURCE_LITERAL:
    case SG_EFFECT_COMMAND_ARG_NO_PROTECTED_PARAMETER:
    case SG_EFFECT_COMMAND_ARG_TAIL_SOURCE_LITERAL:
    case SG_EFFECT_COMMAND_ARG_TAIL_NO_PROTECTED_PARAMETER:
      value = source_origin_requirement(node, clause, storage, error, subjects,
                                        prove_nonliteral);
      break;
    default:
      value = helper_argument_kind(clause->kind)
                  ? framed_argv_requirement(node, clause, storage, error,
                                            subjects, proved_helper_only, 0)
                  : data_argument_requirement(node, clause, storage, error,
                                              subjects);
      break;
    }
    if (*error != SG_OK)
      return value;
    memo->truth[owner] = (uint8_t)value;
  }
  return (fact_truth_t)memo->truth[owner];
}

typedef struct {
  const sg_effect_clause_t *clause;
  setting_projection_t owner[SHELL_DEP_MAX_NODES];
} setting_projection_memo_t;

/* The memo key is only the explicit declaration, not any fallback whose
 * policy happens to consume it. Results borrow no frame bytes. */
static SHELL_NONNULL(1, 2, 3, 5, 6, 7) setting_projection_t
    memoized_declared_setting(setting_projection_memo_t *memo,
                              const sg_effect_clause_t *clause,
                              const shell_dep_node_t *node, uint32_t owner,
                              operand_storage_t *storage, sg_error_t *error,
                              command_subject_index_t *subjects) {
  const sg_effect_clause_t *old = memo->clause;
  if (old != clause &&
      (!old || old->kind != clause->kind ||
       old->owner_policy != clause->owner_policy ||
       old->peer_policy != clause->peer_policy ||
       !equal_operand_model(old->operand_model, clause->operand_model) ||
       !same_setting_test(explicit_setting_test(old),
                          explicit_setting_test(clause)))) {
    memo->clause = clause;
    memset(memo->owner, 0, subjects->graph->node_count * sizeof(*memo->owner));
  }
  if (memo->owner[owner].evidence == SETTING_UNTESTED)
    memo->owner[owner] =
        observe_declared_setting(node, clause, storage, error, subjects);
  return memo->owner[owner];
}

typedef struct {
  shell_dep_pipe_streams_t streams;
  shell_dep_pipe_receivers_t auxiliary;
  bool auxiliary_ready;
  uint16_t mate[SHELL_DEP_MAX_EDGES];
  uint16_t direct_stdin[SHELL_DEP_MAX_NODES];
  uint64_t nonpipe_outputs[NONPIPE_OUTPUT_COUNT]
                          [(SHELL_DEP_MAX_EDGES + 63u) / 64u];
  uint8_t direct_stdin_source_fd; /* Zero until a selected lane is projected. */
  bool ready, mates_ready, nonpipe_outputs_ready;
  unsigned nonpipe_output_mask;
  /* Latest positive environment scope, reusing the underlying stream index.
   * Edge+1 names a witness; the high bit means only possible membership. */
  const st_policy_t *environment_peer;
  uint16_t environment_edge[SHELL_DEP_MAX_NODES];
  uint8_t environment_lane;
  bool environment_ready, environment_reverse;
} pipe_endpoint_index_t;

enum { ENV_PIPE_SCOPE_UNKNOWN = UINT16_C(0x8000) };
_Static_assert(SHELL_DEP_MAX_EDGES < ENV_PIPE_SCOPE_UNKNOWN,
               "environment edge witness fits");

static SHELL_NONNULL(1, 2) void pipe_endpoint_prepare(
    const shell_dep_graph_t *graph, pipe_endpoint_index_t *pipes) {
  if (!pipes->ready) {
    shell_dep_pipe_streams_build(graph, &pipes->streams);
    pipes->ready = true;
  }
}

static SHELL_NONNULL(1, 2, 3) uint16_t
    origin_auxiliary_begin(const shell_dep_graph_t *graph,
                           pipe_endpoint_index_t *pipes,
                           const sg_effect_clause_t *sink) {
  if (!pipes->auxiliary_ready) {
    shell_dep_pipe_receivers_build(graph, &pipes->auxiliary);
    pipes->auxiliary_ready = true;
  }
  return shell_dep_pipe_receivers_begin(
      &pipes->auxiliary, sink->pipe_receiver_descriptor,
      sink->pipe_producer_descriptor == 2u ? 2u : 1u);
}

/* Scan each retained non-pipe standard output route once. Lanes
 * distinguish source descriptors independently from destination classes. */
static SHELL_NONNULL(1, 2) bool diagnostic_output_prepare(
    const shell_dep_graph_t *graph, pipe_endpoint_index_t *index,
    unsigned kind) {
  if (!index->nonpipe_outputs_ready) {
    memset(index->nonpipe_outputs, 0, sizeof(index->nonpipe_outputs));
    index->nonpipe_output_mask = 0;
    for (uint32_t i = 0; i < graph->edge_count; ++i) {
      const shell_dep_edge_t *edge = &graph->edges[i];
      if (edge->source_fd != 1u && edge->source_fd != 2u)
        continue;
      effect_fact_t fact;
      unsigned target = (edge->source_fd == 1u ? 2u : 0u) +
                        (graph->nodes[edge->to].type == SHELL_NODE_FD);
      if (project(graph, i, nonpipe_output_kinds[target], &fact)) {
        index->nonpipe_outputs[target][i / 64u] |= UINT64_C(1) << (i % 64u);
        index->nonpipe_output_mask |= 1u << target;
      }
    }
    index->nonpipe_outputs_ready = true;
  }
  return (index->nonpipe_output_mask & (1u << kind)) != 0;
}

/* next is below edge_count, which is within the bitmap capacity. */
static SHELL_NONNULL(1) uint32_t
    diagnostic_output_next(const uint64_t *bits_by_lane, uint32_t next,
                           uint32_t edge_count) {
  uint32_t lane = next / 64u;
  uint64_t bits = bits_by_lane[lane] & (UINT64_MAX << (next % 64u));
  for (;;) {
    if (bits)
      return 64u * lane + shell_ctz64(bits);
    if (++lane * 64u >= edge_count)
      return edge_count;
    bits = bits_by_lane[lane];
  }
}

/* Keep one demand-projected lane over the shared source census. Alternating
 * policies may change the lane, but they never invent another graph. */
static SHELL_NONNULL(1, 2, 4) sg_error_t
    prepare_direct_stdin(const shell_dep_graph_t *graph,
                         pipe_endpoint_index_t *pipes, unsigned source_fd,
                         uint32_t *visits) {
  if (pipes->direct_stdin_source_fd != source_fd) {
    if (graph->edge_count > SG_EFFECT_MAX_VISITS - *visits)
      return SG_ERR_TRUNC;
    *visits += graph->edge_count;
    pipe_endpoint_prepare(graph, pipes);
    shell_dep_pipe_direct_stdin_sources_for_fd(graph, &pipes->streams,
                                               source_fd, pipes->direct_stdin);
    pipes->direct_stdin_source_fd = (uint8_t)source_fd;
  }
  return SG_OK;
}

static SHELL_NONNULL(1, 2, 4, 5, 6, 7, 8) fact_truth_t
    pipe_from_violation(const shell_dep_graph_t *graph,
                        const sg_effect_clause_t *clause, uint32_t owner,
                        pipe_endpoint_index_t *pipes, uint32_t *visits,
                        sg_error_t *error, command_subject_index_t *subjects,
                        uint32_t *edge_out) {
  fact_truth_t subject = memoized_command_test(subjects, &graph->nodes[owner],
                                               clause->owner_policy, error);
  if (*error != SG_OK || subject == FACT_NO)
    return FACT_NO;
  fact_truth_t proof = launch_stdin_allowed(
      graph->nodes[owner].cmd.launch_stdin_routes, SHELL_DEP_LAUNCH_STDIN_PIPE);
  if (proof == FACT_YES) {
    proof = FACT_UNKNOWN;
    if (!(graph->status & SHELL_DEP_STATUS_UNRESOLVED_ARITHMETIC)) {
      unsigned source_fd = clause->pipe_producer_descriptor
                               ? clause->pipe_producer_descriptor
                               : 1u;
      *error = prepare_direct_stdin(graph, pipes, source_fd, visits);
      if (*error != SG_OK)
        return FACT_UNKNOWN;
      uint16_t source = pipes->direct_stdin[owner];
      if (source) {
        uint32_t edge = (uint32_t)source - 1u;
        *edge_out = edge;
        proof = memoized_command_test(subjects,
                                      &graph->nodes[graph->edges[edge].from],
                                      clause->peer_policy, error);
      }
    }
  }
  return requirement_violation(subject, proof);
}

static fact_truth_t soft_limit_interval(shell_flow_soft_limit_range_t range,
                                        uint32_t minimum, uint32_t maximum) {
  uint32_t low = minimum + 1u, high = maximum + 1u;
  if (!range.upper)
    return FACT_UNKNOWN;
  if (range.lower >= low && range.upper <= high)
    return FACT_YES;
  if (range.upper < low || range.lower > high)
    return FACT_NO;
  return FACT_UNKNOWN;
}

static SHELL_NONNULL(1) fact_truth_t
    launch_soft_limit_test(const sg_effect_clause_t *clause,
                           const shell_flow_soft_limit_index_t *index,
                           const uint8_t *relation, uint32_t owner) {
  if (!index)
    return FACT_UNKNOWN;
  fact_truth_t interval =
      soft_limit_interval(index->launch[owner], clause->minimum_soft_limit,
                          clause->maximum_soft_limit);
  if (!clause->cpu_soft_equals_hard || interval == FACT_NO)
    return interval;
  uint8_t options = relation[owner];
  return options == SHELL_FLOW_RESOURCE_BELOW_HARD ? FACT_NO
         : options == SHELL_FLOW_RESOURCE_AT_HARD  ? interval
                                                   : FACT_UNKNOWN;
}

/* Use the original pathname-open census and its setup coverage, not the
 * command's launch-state range. Missing capture cannot pass a strict rule. */
static SHELL_NONNULL(1, 2, 5, 6, 7, 8, 9, 10) sg_error_t
    eval_open_setup_limit(const sg_effect_step_t *step,
                          const shell_dep_graph_t *graph,
                          const shell_flow_command_index_t *phases,
                          const shell_flow_soft_limit_setup_index_t *limits,
                          setup_open_index_t *opens,
                          command_subject_index_t *subjects, uint32_t *visits,
                          sg_effect_result_t *best, int *rank, bool *decided) {
  bool proof_only = step->rule.action == SG_EFFECT_DENY_IF;
  const sg_effect_clause_t *clause = &step->rule.first;
  uint8_t captures = setup_limit_captures(clause);
  bool input = captures & SG_CAPTURE_INPUT_OPENS;
  bool output = captures & SG_CAPTURE_OUTPUT_OPENS;
  if ((input && !graph->input_opens_captured) ||
      (output && !graph->output_opens_captured)) {
    if (!proof_only)
      consider(best, rank, step, FACT_UNKNOWN, UINT32_MAX, UINT32_MAX,
               UINT32_MAX, UINT32_MAX);
    return SG_OK;
  }
  if (proof_only && !limits)
    return SG_OK;
  if (graph->edge_count > SG_EFFECT_MAX_VISITS - *visits)
    return SG_ERR_TRUNC;
  *visits += graph->edge_count;
  if (input)
    index_input_opens(graph, phases, opens);
  else
    index_setup_opens(graph, phases, opens);
  if (clause->path)
    prepare_open_scope(opens, clause);
  uint16_t end = opens->count + (input ? opens->input_count : 0u);
  uint8_t seen[SHELL_DEP_MAX_NODES] = {0};
  for (uint16_t j = output ? 0 : opens->count; j < end; ++j) {
    uint16_t id = opens->edges[j];
    bool read = j >= opens->count;
    uint32_t owner = read ? graph->edges[id].to : graph->edges[id].from;
    uint32_t doc = read ? graph->edges[id].from : graph->edges[id].to;
    if (seen[doc])
      continue;
    seen[doc] = 1;
    fact_truth_t proof =
        limits && opens->phase_truth[j] == FACT_YES
            ? soft_limit_interval(limits->setup[owner],
                                  clause->minimum_setup_soft_limit,
                                  clause->maximum_soft_limit)
            : FACT_UNKNOWN;
    if (proof == FACT_YES || (proof_only && proof == FACT_UNKNOWN))
      continue;
    fact_truth_t scope = setup_attribute_scope(graph, opens, clause, j);
    if (scope == FACT_NO || (proof_only && scope == FACT_UNKNOWN))
      continue;
    sg_error_t error = SG_OK;
    fact_truth_t subject = memoized_command_test(subjects, &graph->nodes[owner],
                                                 clause->owner_policy, &error);
    if (error != SG_OK)
      return error;
    if (scope < subject)
      subject = scope;
    fact_truth_t violation = requirement_violation(subject, proof);
    consider(best, rank, step, violation, id, UINT32_MAX, owner, UINT32_MAX);
    if (violation == FACT_YES) {
      *decided = true;
      return SG_OK;
    }
  }
  return SG_OK;
}

static SHELL_NONNULL(1, 2, 3, 4, 5, 6, 7) fact_truth_t
    select_file_tail(const shell_dep_node_t *node,
                     const sg_effect_clause_t *selector,
                     operand_storage_t *storage,
                     command_subject_index_t *subjects,
                     unsigned char argv[EFFECT_ARGV_CAPACITY],
                     path_tail_t *tail, sg_error_t *error, size_t *field_start);

/* Keep the existential target test inside each covered directory route.
 * A different selected target can witness a protected path in each lane. */
static SHELL_NONNULL(1, 2, 4, 5, 6, 7) fact_truth_t selected_file_tail_scope(
    const shell_dep_graph_t *graph, const sg_effect_clause_t *selector,
    uint32_t owner, operand_storage_t *storage, uint32_t *visits,
    sg_error_t *error, command_subject_index_t *subjects, size_t *field_start) {
  const shell_dep_node_t *node = &graph->nodes[owner];
  unsigned char argv[EFFECT_ARGV_CAPACITY];
  path_tail_t tail;
  fact_truth_t selected = select_file_tail(node, selector, storage, subjects,
                                           argv, &tail, error, field_start);
  if (selected != FACT_YES || *error != SG_OK)
    return selected;
  uint16_t alternate = node->cmd.cwd_alternate;
  unsigned lanes = alternate ? 2 : 1;
  fact_truth_t scope[2] = {FACT_NO, FACT_NO};
  shell_dep_doc_t doc;
  fact_truth_t field;
  while ((field = path_tail_next(&tail, &node->cmd, &doc)) != FACT_NO) {
    for (unsigned lane = 0; lane < lanes; lane++) {
      if (scope[lane] == FACT_YES)
        continue;
      if (*visits == SG_EFFECT_MAX_VISITS) {
        *error = SG_ERR_TRUNC;
        return FACT_UNKNOWN;
      }
      ++*visits;
      fact_truth_t match = FACT_UNKNOWN;
      if (field == FACT_YES) {
        if (alternate) {
          doc.cwd_known = doc.cwd_absolute = true;
          doc.cwd_alternate = 0;
          doc.cwd_offset = lane ? alternate - 1u : node->cmd.cwd_offset;
        }
        match = path_test(graph, &doc, selector);
      }
      if (match > scope[lane])
        scope[lane] = match;
    }
    if (scope[0] == FACT_YES && (lanes == 1 || scope[1] == FACT_YES))
      return FACT_YES;
  }
  return lanes == 1 || scope[0] == scope[1] ? scope[0] : FACT_UNKNOWN;
}

/* A scope is only the selected requested path operand. A proven
 * out-of-scope target cannot trigger the rule. Sharing an argv slot
 * does not prove a separate permission request and target. */
static SHELL_NONNULL(1, 2, 4, 5, 6, 7) fact_truth_t
    scoped_octal_mode_violation(const shell_dep_graph_t *graph,
                                const sg_effect_rule_t *rule, uint32_t owner,
                                operand_storage_t *storage, uint32_t *visits,
                                sg_error_t *error,
                                command_subject_index_t *subjects) {
  bool multiple = rule->second.kind == SG_EFFECT_PERMISSION_TARGET_TAIL;
  effect_fact_t target;
  fact_truth_t scope;
  size_t target_start = SIZE_MAX;
  if (multiple)
    scope = selected_file_tail_scope(graph, &rule->second, owner, storage,
                                     visits, error, subjects, &target_start);
  else {
    if (!project_clause(graph, owner, &rule->second, &target, storage, error,
                        subjects) ||
        *error != SG_OK)
      return FACT_NO;
    scope = clause_test(graph, &rule->second, &target, NULL, error, subjects);
  }
  if (scope == FACT_NO || *error != SG_OK)
    return FACT_NO;
  uint32_t slot = UINT32_MAX;
  fact_truth_t mode = modeled_value_requirement(
      &graph->nodes[owner], &rule->first, storage, error, subjects, &slot);
  if ((!multiple && slot == target.operand_slot) ||
      (multiple && slot != UINT32_MAX && slot >= target_start))
    return FACT_UNKNOWN;
  return scope < mode ? scope : mode;
}

/* These installed requirements have one command subject and no second
 * clause. The matched owner and logical work must retain depgraph order. */
static SHELL_NONNULL(1, 2, 4, 5, 6, 7, 8, 9, 10) sg_error_t
    eval_required_command(const sg_effect_step_t *step,
                          const shell_dep_graph_t *graph,
                          const shell_flow_command_index_t *reachable,
                          uint32_t *visits, sg_effect_result_t *best, int *rank,
                          bool *decided, command_subject_index_t *subjects,
                          argv_property_memo_t *form_memo,
                          pipe_endpoint_index_t *pipes,
                          file_projection_cache_t *file_cache,
                          const shell_flow_soft_limit_index_t *limits,
                          const uint8_t *limit_relation) {
  const sg_effect_clause_t *clause = &step->rule.first;
  if (!reachable && step->rule.action == SG_EFFECT_DENY_IF &&
      helper_root_target_kind(clause->kind))
    return SG_OK;
  bool cwd_match = unary_cwd_match_rule(&step->rule);
  bool destination = destination_kind(clause->kind);
  bool origin_binding_scope = origin_binding_scope_rule(&step->rule);
  bool helper_limit_scope = helper_launch_limit_scope_rule(&step->rule);
  bool origin_data_position = origin_data_position_rule(&step->rule);
  bool argv_property = argv_property_kind(clause->kind);
  bool launch_property = launch_requirement_kind(clause->kind);
  operand_storage_t storage;
  uint32_t next = 0;
  sg_error_t error = SG_OK;
  for (;;) {
    uint32_t owner =
        reachable && (protected_parameter_kind(clause->kind) ||
                      source_tail_kind(clause->kind))
            ? charge_effect_owner(
                  shell_flow_command_next_possible(reachable, (uint8_t)next,
                                                   (uint8_t)graph->node_count),
                  graph->node_count, &next, visits)
            : next_effect_owner(reachable, graph->node_count, &next, visits);
    if (owner == EFFECT_OWNER_LIMIT)
      return SG_ERR_TRUNC;
    if (owner == EFFECT_OWNER_END)
      return SG_OK;
    const shell_dep_node_t *node = &graph->nodes[owner];
    if (node->type != SHELL_NODE_CMD ||
        node->cmd.kind != SHELL_COMMAND_SIMPLE || !node->cmd.token_count)
      continue;
    /* A built limit projection can exclude a structural invocation.
     * An unavailable projection remains subject to ordinary uncertainty. */
    if (limits && !limits->launch[owner].upper)
      continue;
    fact_truth_t scope = FACT_YES;
    if (helper_limit_scope) {
      scope =
          memoized_declared_helper_scope(form_memo, &step->rule.second, node,
                                         owner, &storage, &error, subjects);
      if (error != SG_OK)
        return error;
      if (scope == FACT_NO ||
          (scope == FACT_UNKNOWN && step->rule.action == SG_EFFECT_DENY_IF))
        continue;
    }
    if (origin_binding_scope) {
      const sg_effect_clause_t *binding = &step->rule.second;
      scope =
          origin_file_operand_scope_kind(binding->kind)
              ? origin_operand_binding_scope(graph, binding, owner, &storage,
                                             &error, subjects, file_cache)
              : property_test(graph, binding, owner, subjects->document_keys);
      if (error != SG_OK)
        return error;
      if (scope == FACT_NO)
        continue;
    }
    if (origin_data_position) {
      /* A failed authored placement is the scope witness. This also warms
       * admitted argv membership before the source-word projection. */
      scope = framed_argv_requirement(
          node, &step->rule.second, &storage, &error, subjects,
          step->rule.second.kind ==
                  SG_EFFECT_COMMAND_HELPER_ARG_IN_MARKED_TAIL &&
              step->rule.action == SG_EFFECT_DENY_IF,
          0);
      if (error != SG_OK)
        return error;
      if (scope == FACT_NO)
        continue;
    }
    if (cwd_match) {
      effect_fact_t witness;
      if (!project_clause(graph, owner, clause, &witness, &storage, &error,
                          subjects))
        continue;
      fact_truth_t match =
          clause_test(graph, clause, &witness, NULL, &error, subjects);
      if (error != SG_OK)
        return error;
      consider(best, rank, step, match, UINT32_MAX, UINT32_MAX, owner,
               UINT32_MAX);
      if (match == FACT_YES) {
        *decided = true;
        return SG_OK;
      }
      continue;
    }
    uint32_t edge = UINT32_MAX;
    fact_truth_t violation =
        clause->kind == SG_EFFECT_COMMAND_OCTAL_MODE_MASK &&
                (step->rule.second.kind == SG_EFFECT_PERMISSION_TARGET ||
                 step->rule.second.kind == SG_EFFECT_PERMISSION_TARGET_TAIL)
            ? scoped_octal_mode_violation(graph, &step->rule, owner, &storage,
                                          visits, &error, subjects)
        : clause->kind == SG_EFFECT_COMMAND_STDIN_PIPE_FROM
            ? pipe_from_violation(graph, clause, owner, pipes, visits, &error,
                                  subjects, &edge)
        : soft_limit_kind(clause->kind)
            ? launch_requirement_violation(
                  graph, clause, owner,
                  launch_soft_limit_test(clause, limits, limit_relation, owner),
                  &error, subjects)
        : step->rule.action == SG_EFFECT_DENY_IF &&
                (launch_cwd_file_kind(clause->kind) ||
                 route_binding_kind(clause->kind))
            ? launch_requirement_violation(
                  graph, clause, owner,
                  launch_binding_tree_test(graph, &node->cmd, clause, true,
                                           subjects->document_keys),
                  &error, subjects)
        : launch_property
            ? requirement_test(graph, clause, owner, &error, subjects)
        : argv_property
            ? memoized_argv_property(form_memo, clause, node, owner, &storage,
                                     &error, subjects,
                                     step->rule.action == SG_EFFECT_DENY_IF)
        : destination ? modeled_value_requirement(node, clause, &storage,
                                                  &error, subjects, NULL)
                      : file_requirement(graph, clause, owner, &storage, &error,
                                         subjects, file_cache);
    if (error != SG_OK)
      return error;
    if (scope < violation)
      violation = scope;
    consider(best, rank, step, violation, edge, UINT32_MAX, owner,
             edge == UINT32_MAX ? UINT32_MAX : graph->edges[edge].from);
    if (violation == FACT_YES) {
      *decided = true;
      return SG_OK;
    }
  }
}

/* On the fourth distinct cold proof the schedule supersedes the tiny
 * singleton cache, so no eviction or graph-sized initialization is needed. */
enum { ROUTE_LABEL_ORDER_AFTER_MISSES = 4 };

typedef struct {
  shell_flow_schedule_t value;
  uint16_t singleton_point[ROUTE_LABEL_ORDER_AFTER_MISSES - 1];
  uint8_t singleton_count, singleton_cyclic, cold_route_misses;
  bool ready;
} flow_schedule_cache_t;

static SHELL_NONNULL(1, 2, 3) void ensure_flow_schedule(
    const shell_flow_graph_t *flow, const shell_flow_point_set_t *reached,
    flow_schedule_cache_t *cache) {
  if (!cache->ready) {
    shell_flow_schedule_build(flow, reached, &cache->value);
    cache->ready = true;
  }
}

/* Allow a reused schedule but keep the historical logical charge at each
 * active name change. The same charge bounds a cold worklist, where two
 * bits may reach a point and each visit sees at most two successors. */
static SHELL_NONNULL(1, 2, 3) sg_error_t
    charge_env_flow(const shell_flow_graph_t *flow,
                    const shell_flow_command_index_t *reachable,
                    uint32_t *visits) {
  uint32_t max_work = 6u * flow->point_count + reachable->invocation_count +
                      reachable->success_count;
  if (max_work > SG_EFFECT_MAX_VISITS - *visits)
    return SG_ERR_TRUNC;
  *visits += max_work;
  return SG_OK;
}

typedef struct {
  const shell_dep_graph_t *graph;
  /* Optional CFG and matching reachability data for this evaluation. */
  const shell_flow_graph_t *flow;
  const shell_flow_command_index_t *reachable;
  const shell_flow_point_set_t *reached;
  flow_schedule_cache_t *schedule;
} env_flow_context_t;

static SHELL_NONNULL(1, 3, 4, 5) const env_inherited_entry_t *memo_env_flow(
    const env_flow_context_t *ctx, sg_effect_operand_bytes_t name,
    env_prefix_index_t *index, uint32_t *visits, sg_error_t *error) {
  size_t age = 0;
  for (; age < index->cache_width; ++age) {
    unsigned slot = index->inherited_lru[age];
    const env_inherited_entry_t *entry = &index->inherited[slot];
    if (equal_operand_bytes(entry->name, name))
      break;
  }
  bool hit = age < index->cache_width;
  if (!hit)
    age = index->cache_width - 1u;
  uint8_t slot = index->inherited_lru[age];
  for (; age; --age)
    index->inherited_lru[age] = index->inherited_lru[age - 1u];
  index->inherited_lru[0] = slot;
  env_inherited_entry_t *entry = &index->inherited[slot];
  if (hit)
    return entry;
  /* A lone query uses the worklist; several uncached names can share the
   * same schedule. Reuse an existing schedule regardless of which analysis
   * built it. No schedule is needed when local or warm values settle all rows.
   */
  if (!ctx->schedule->ready && index->count > 1u &&
      ++index->cold_profile_names == 3u) {
    if (ctx->flow->point_count > SG_EFFECT_MAX_VISITS - *visits) {
      *error = SG_ERR_TRUNC;
      return NULL;
    }
    *visits += ctx->flow->point_count;
    ensure_flow_schedule(ctx->flow, ctx->reached, ctx->schedule);
  }
  void *storage = *index->inherited_storage;
  if (!storage) {
    size_t width = index->exact_environment
                       ? sizeof(shell_flow_env_value_index_t)
                       : sizeof(shell_flow_env_index_t);
    storage = malloc(index->cache_width * width);
    if (!storage) {
      *error = SG_ERR_MEMORY;
      return NULL;
    }
    *index->inherited_storage = storage;
  }
  entry->name = name;
  const shell_flow_schedule_t *schedule =
      ctx->schedule->ready ? &ctx->schedule->value : NULL;
  if (index->exact_environment) {
    entry->values = &((shell_flow_env_value_index_t *)storage)[slot];
    shell_flow_env_value_index_build(ctx->graph, ctx->flow, ctx->reachable,
                                     schedule, name.data, name.length,
                                     entry->values);
  } else {
    entry->presence = &((shell_flow_env_index_t *)storage)[slot];
    shell_flow_env_index_build_scheduled(ctx->graph, ctx->flow, ctx->reachable,
                                         schedule, name.data, name.length,
                                         entry->presence);
  }
  return entry;
}

/* Build and charge each active row once. The wider name memo is independent
 * of profile order and may already contain the result. */
static SHELL_NONNULL(1, 2, 4) sg_error_t
    prepare_env_row(const env_flow_context_t *ctx, env_prefix_index_t *index,
                    size_t row, uint32_t *visits) {
  if (index->active_inherited[row])
    return SG_OK;
  sg_error_t error = charge_env_flow(ctx->flow, ctx->reachable, visits);
  if (error != SG_OK)
    return error;
  sg_effect_operand_bytes_t name = index->names[row];
  index->active_inherited[row] =
      memo_env_flow(ctx, name, index, visits, &error);
  return error;
}

static SHELL_NONNULL(1) uint8_t
    inherited_env_state(const env_prefix_index_t *index,
                        const env_inherited_entry_t *inherited,
                        uint32_t owner) {
  if (!inherited)
    return SHELL_FLOW_ENV_UNKNOWN;
  return index->exact_environment
             ? shell_flow_env_value_presence(inherited->values, (uint8_t)owner)
             : inherited->presence->launch[owner];
}

static SHELL_NONNULL(1) uint8_t
    launch_env_state(const env_prefix_index_t *index,
                     const env_inherited_entry_t *inherited, uint32_t owner) {
  return index->latest[0][owner] ? SHELL_FLOW_ENV_PRESENT
                                 : inherited_env_state(index, inherited, owner);
}

/* Presence uses the same predicate as REQUIRE, projected once for the
 * active name. A fallback graph contributes certified explicit prefixes
 * only; a modeled graph also supplies inherited state and reachability. */
static SHELL_NONNULL(3) void prepare_env_presence(
    const shell_flow_graph_t *flow, const shell_flow_command_index_t *reachable,
    env_prefix_index_t *index, const env_inherited_entry_t *inherited,
    uint32_t node_count) {
  if (index->presence_ready)
    return;
  memset(&index->presence, 0, sizeof index->presence);
  uint32_t count = flow ? reachable->invocation_count : node_count;
  for (uint32_t j = 0; j < count; ++j) {
    uint8_t owner =
        flow ? flow->points[reachable->invocation[j]].owner : (uint8_t)j;
    if (launch_env_state(index, inherited, owner) == SHELL_FLOW_ENV_PRESENT)
      shell_flow_owner_insert(&index->presence, owner);
  }
  index->presence_ready = true;
}

/* A temporary local assignment replaces the whole inherited set, not just
 * one candidate. A nonliteral local value is present but opaque. */
static SHELL_NONNULL(4) shell_flow_env_alternatives_t
    launch_env_alternatives(const shell_dep_doc_t *local,
                            const env_inherited_entry_t *inherited,
                            uint8_t owner,
                            char storage[SG_EFFECT_MAX_OPERAND_TEXT]) {
  if (!local)
    return inherited
               ? shell_flow_env_value_alternatives(inherited->values, owner)
               : (shell_flow_env_alternatives_t){.may_be_absent = true,
                                                 .opaque_value = true};
  shell_flow_env_alternatives_t out = {0};
  size_t length;
  if (shell_dep_doc_write_literal_prefix(local, storage,
                                         SG_EFFECT_MAX_OPERAND_TEXT, &length)) {
    out.literals[0] = (shell_flow_env_literal_t){storage, length};
    out.count = 1;
  } else {
    out.opaque_value = true;
  }
  return out;
}

typedef fact_truth_t (*effective_env_value_test_t)(
    sg_effect_operand_bytes_t value, const void *context);

/* Reduce each potentially winning value before the next row reuses its
 * bytes. An opaque winner cannot authorize a fallback on the same route.
 * Bindings across names are independently widened, never coalesced. */
static inline SHELL_NONNULL(1, 2, 4, 5, 6, 7) fact_truth_t
    effective_env_winners_test(const env_flow_context_t *ctx,
                               env_prefix_index_t *index, uint8_t owner,
                               uint32_t *visits, sg_error_t *error,
                               effective_env_value_test_t test,
                               const void *test_context, bool keeps_empty,
                               fact_truth_t fallback_grade,
                               bool *may_fallback) {
  char storage[SG_EFFECT_MAX_OPERAND_TEXT];
  bool fallback = true;
  unsigned grades = 0;
  for (size_t row = 0; row < index->count && fallback; ++row) {
    const shell_dep_doc_t *local = index->latest[row][owner];
    if (!local && ctx->flow) {
      *error = prepare_env_row(ctx, index, row, visits);
      if (*error != SG_OK)
        return FACT_UNKNOWN;
    }
    shell_flow_env_alternatives_t values = launch_env_alternatives(
        local, index->active_inherited[row], owner, storage);
    if (values.opaque_value)
      return FACT_UNKNOWN;
    fallback = values.may_be_absent;
    for (uint8_t j = 0; j < values.count; ++j) {
      shell_flow_env_literal_t value = values.literals[j];
      if (!value.length && !keeps_empty) {
        fallback = true;
        continue;
      }
      fact_truth_t result = test(
          (sg_effect_operand_bytes_t){value.data, value.length}, test_context);
      if (result == FACT_UNKNOWN)
        return FACT_UNKNOWN;
      grades |= 1u << result;
      if (grades == ((1u << FACT_YES) | (1u << FACT_NO)))
        return FACT_UNKNOWN;
    }
  }
  if (may_fallback)
    *may_fallback = fallback;
  if (fallback)
    grades |= 1u << fallback_grade;
  return grades == (1u << FACT_YES)  ? FACT_YES
         : grades == (1u << FACT_NO) ? FACT_NO
                                     : FACT_UNKNOWN;
}

static SHELL_NONNULL(2) fact_truth_t
    test_effective_setting(sg_effect_operand_bytes_t value, const void *test) {
  return compare_setting_value(value, *(const setting_test_t *)test);
}

static SHELL_NONNULL(1, 2, 4, 5) fact_truth_t
    effective_env_profile_test(const env_flow_context_t *ctx,
                               env_prefix_index_t *index, uint8_t owner,
                               uint32_t *visits, sg_error_t *error) {
  return effective_env_winners_test(
      ctx, index, owner, visits, error, test_effective_setting,
      &index->expected_profile, index->profile_keeps_empty,
      (fact_truth_t)index->profile_fallback_grade, NULL);
}

static SHELL_NONNULL(1, 2, 3, 4, 6) sg_error_t
    prepare_effective_profile(const sg_effect_step_t *step,
                              const shell_dep_graph_t *graph,
                              const sg_effect_operand_bytes_t *names,
                              env_prefix_index_t *index,
                              setting_test_t expected, uint32_t *visits,
                              fact_truth_t fallback_grade, bool keep_empty) {
  sg_error_t error =
      index_env_profile(graph, names, step->env_profile_count, index, visits);
  if (error != SG_OK)
    return error;
  if (!index->profile_test_ready || index->profile_keeps_empty != keep_empty ||
      index->profile_fallback_grade != fallback_grade ||
      !same_setting_test(index->expected_profile, expected)) {
    index->profile_test_ready = true;
    index->profile_keeps_empty = keep_empty;
    index->profile_fallback_grade = (uint8_t)fallback_grade;
    index->expected_profile = expected;
    memset(index->profile_comparison, 0,
           graph->node_count * sizeof(*index->profile_comparison));
  }
  return SG_OK;
}

static SHELL_NONNULL(1, 2, 4, 5) fact_truth_t
    memoized_effective_profile_test(const env_flow_context_t *ctx,
                                    env_prefix_index_t *index, uint8_t owner,
                                    uint32_t *visits, sg_error_t *error) {
  uint8_t memo = index->profile_comparison[owner];
  if (memo)
    return (fact_truth_t)(memo - 1u);
  fact_truth_t proof =
      effective_env_profile_test(ctx, index, owner, visits, error);
  if (*error == SG_OK)
    index->profile_comparison[owner] = (uint8_t)(proof + 1u);
  return proof;
}

/* A canonical relative entry has no parent segment and needs no copy or
 * filesystem lookup to prove lexical membership in its known CWD. */
static bool canonical_workspace_path_entry(const char *entry, size_t length) {
  if (!length || length > SG_EFFECT_MAX_PATH || memchr(entry, 0, length))
    return false;
  if (length == 1 && entry[0] == '.')
    return true;
  size_t prefix = length > 2 && entry[0] == '.' && entry[1] == '/' ? 2u : 0u;
  return valid_path_suffix(entry, length, prefix, true);
}

/* Root declarations are already framed and bounded by installation. A
 * path-list entry is checked against the union, with segment boundaries. */
static SHELL_NONNULL(2) fact_truth_t
    env_path_list_test(sg_effect_operand_bytes_t value,
                       const sg_effect_clause_t *clause, const char *root,
                       size_t root_length) {
  if (!root)
    return FACT_UNKNOWN;
  if (!value.length)
    return FACT_NO;
  sg_effect_operand_bytes_t roots[EFFECT_PATH_ROOT_LIMIT];
  size_t count = 0;
  if (clause->kind == SG_EFFECT_COMMAND_ENV_PATH_LIST_IN_TREES)
    count = read_framed_path_roots(root, root_length, roots);
  else
    roots[count++] = (sg_effect_operand_bytes_t){root, root_length};
  size_t start = 0;
  for (size_t i = 0; i <= value.length; ++i) {
    if (i < value.length && value.data[i] != ':')
      continue;
    const char *entry = value.data + start;
    size_t length = i - start;
    start = i + 1u;
    if (length && entry[0] != '/' &&
        clause->kind == SG_EFFECT_COMMAND_ENV_WORKSPACE_PATH_LIST) {
      if (!canonical_workspace_path_entry(entry, length))
        return FACT_NO;
      continue;
    }
    if (!valid_path_components(entry, length, true))
      return FACT_NO;
    size_t j = 0;
    while (j < count &&
           !path_in_lexical_tree(entry, length, roots[j].data, roots[j].length))
      ++j;
    if (j == count)
      return FACT_NO;
  }
  return FACT_YES;
}

typedef struct {
  sg_effect_operand_bytes_t base, relative;
  fact_truth_t valid;
} launch_environment_root_t;

/* A relative declaration is eligible only when its invocation supplies a
 * proved canonical anchor. Retain two spans rather than joining a path or
 * resolving any runtime aliases. */
static launch_environment_root_t
project_environment_root(sg_effect_operand_bytes_t root,
                         sg_effect_operand_bytes_t cwd, bool relative_enabled) {
  if (valid_path_components(root.data, root.length, true))
    return (launch_environment_root_t){.base = root, .valid = FACT_YES};
  if (!relative_enabled || !root.length || root.data[0] == '/' ||
      !canonical_workspace_path_entry(root.data, root.length))
    return (launch_environment_root_t){.valid = FACT_NO};
  if (!cwd.data)
    return (launch_environment_root_t){.valid = FACT_UNKNOWN};
  sg_effect_operand_bytes_t tail = root;
  if (root.length == 1 && root.data[0] == '.')
    tail = (sg_effect_operand_bytes_t){0};
  else if (root.length > 2 && root.data[0] == '.' && root.data[1] == '/')
    tail = (sg_effect_operand_bytes_t){root.data + 2, root.length - 2u};
  return (launch_environment_root_t){cwd, tail, FACT_YES};
}

enum launch_path_relation {
  LAUNCH_PATH_TREE,
  LAUNCH_PATH_STRICT_TREE,
  LAUNCH_PATH_EXACT,
};

static fact_truth_t launch_path_in_environment_scope(
    document_key_view_t path, launch_environment_root_t root,
    enum launch_path_relation relation, unsigned maximum_depth) {
  if (root.valid != FACT_YES)
    return root.valid;
  if (path.length == FILE_KEY_UNKNOWN)
    return FACT_UNKNOWN;
  bool relative = root.relative.length != 0;
  bool strict = relation == LAUNCH_PATH_STRICT_TREE;
  fact_truth_t base =
      file_tree_membership(path.path, path.length, path.parent, root.base.data,
                           root.base.length, strict || relative);
  if (base != FACT_YES)
    return base;
  if (!relative)
    return (relation == LAUNCH_PATH_EXACT && path.length != root.base.length) ||
                   !relative_target_depth_allowed(
                       path.path, path.length, root.base.length, maximum_depth)
               ? FACT_NO
               : FACT_YES;
  size_t skip = root.base.length + (root.base.length != 1u);
  size_t length = path.length - skip;
  if (relation == LAUNCH_PATH_EXACT && length != root.relative.length)
    return FACT_NO;
  return (!strict || length > root.relative.length) &&
                 path_in_lexical_tree(path.path + skip, length,
                                      root.relative.data,
                                      root.relative.length) &&
                 relative_target_depth_allowed(path.path, path.length,
                                               skip + root.relative.length,
                                               maximum_depth)
             ? FACT_YES
             : FACT_NO;
}

static SHELL_NONNULL(1, 2) sg_effect_operand_bytes_t
    canonical_command_cwd(const shell_dep_graph_t *graph,
                          const shell_dep_cmd_t *cmd) {
  sg_effect_operand_bytes_t cwd = command_cwd_bytes(graph, cmd);
  return valid_path_components(cwd.data, cwd.length, true)
             ? cwd
             : (sg_effect_operand_bytes_t){0};
}

/* Both executable and file policies use the same colon entry grammar.
 * Empty entries remain explicit; they are not markers for the launch CWD. */
static SHELL_NONNULL(3) launch_environment_root_t
    next_environment_root(sg_effect_operand_bytes_t list,
                          sg_effect_operand_bytes_t cwd, size_t *next,
                          bool relative_enabled) {
  size_t start = *next;
  size_t end = start;
  while (end < list.length && list.data[end] != ':')
    ++end;
  *next = end + 1u;
  return end == start
             ? (launch_environment_root_t){.valid = FACT_NO}
             : project_environment_root(
                   (sg_effect_operand_bytes_t){list.data + start, end - start},
                   cwd, relative_enabled);
}

/* A value is an authored list of roots, not PATH lookup. The entire
 * declaration must be valid; a matching early entry cannot mask malformed
 * later entries. A relative entry borrows only the known launch CWD. */
static fact_truth_t executable_in_environment_roots(
    document_key_view_t request, sg_effect_operand_bytes_t roots,
    sg_effect_operand_bytes_t cwd, bool relative_enabled) {
  bool matched = false, opaque = false;
  for (size_t next = 0; next <= roots.length;) {
    launch_environment_root_t root =
        next_environment_root(roots, cwd, &next, relative_enabled);
    if (root.valid == FACT_NO)
      return FACT_NO;
    fact_truth_t member = launch_path_in_environment_scope(
        request, root, LAUNCH_PATH_STRICT_TREE, 0);
    opaque |= member == FACT_UNKNOWN;
    matched |= member == FACT_YES;
  }
  return opaque ? FACT_UNKNOWN : matched ? FACT_YES : FACT_NO;
}

typedef struct {
  launch_environment_root_t members[EFFECT_PATH_ROOT_LIMIT];
  uint8_t count;
} launch_environment_root_list_t;

/* Compile each possible launch value once. A malformed root invalidates
 * that value even when an earlier root covers a target. An unsupported
 * list length cannot prove a policy result. */
static SHELL_NONNULL(5) fact_truth_t
    project_environment_root_list(sg_effect_operand_bytes_t bytes,
                                  sg_effect_operand_bytes_t cwd,
                                  bool relative_enabled, bool list,
                                  launch_environment_root_list_t *roots) {
  roots->count = 0;
  if (!list) {
    roots->members[roots->count++] =
        project_environment_root(bytes, cwd, relative_enabled);
    return roots->members[0].valid;
  }
  fact_truth_t valid = FACT_YES;
  for (size_t next = 0; next <= bytes.length;) {
    launch_environment_root_t root =
        next_environment_root(bytes, cwd, &next, relative_enabled);
    if (root.valid == FACT_NO)
      return FACT_NO;
    if (roots->count == EFFECT_PATH_ROOT_LIMIT)
      return FACT_UNKNOWN;
    roots->members[roots->count++] = root;
    if (root.valid < valid)
      valid = root.valid;
  }
  return valid;
}

static SHELL_NONNULL(2) fact_truth_t
    path_in_environment_root_list(document_key_view_t path,
                                  const launch_environment_root_list_t *roots,
                                  bool strict, unsigned maximum_depth) {
  fact_truth_t proof = FACT_NO;
  for (uint8_t i = 0; i < roots->count; ++i) {
    fact_truth_t member = launch_path_in_environment_scope(
        path, roots->members[i],
        strict ? LAUNCH_PATH_STRICT_TREE : LAUNCH_PATH_TREE, maximum_depth);
    if (member == FACT_YES)
      return FACT_YES;
    if (member > proof)
      proof = member;
  }
  return proof;
}

static bool env_workspace_single_path_list_kind(sg_effect_kind_t kind) {
  return kind == SG_EFFECT_COMMAND_FILE_IN_ENV_PATH_LIST ||
         kind == SG_EFFECT_COMMAND_STDIN_FILE_IN_ENV_PATH_LIST ||
         kind == SG_EFFECT_COMMAND_OUTPUT_FILE_IN_ENV_PATH_LIST ||
         env_workspace_output_mode_kind(kind) ||
         kind == SG_EFFECT_COMMAND_CWD_IN_ENV_PATH_LIST;
}

/* The optional second path comes from the same widened descriptor summary.
 * Resolve each environment value once, including its validation, before
 * checking every candidate against that value. Mixed pairs stay unknown. */
static fact_truth_t launch_paths_in_environment_roots(
    document_key_view_t first, const document_key_view_t *second,
    sg_effect_operand_bytes_t bytes, sg_effect_operand_bytes_t cwd,
    bool relative_enabled, bool list) {
  launch_environment_root_list_t roots;
  fact_truth_t valid =
      project_environment_root_list(bytes, cwd, relative_enabled, list, &roots);
  if (valid != FACT_YES)
    return valid;
  fact_truth_t proof = path_in_environment_root_list(first, &roots, false, 0);
  if (second && proof != FACT_UNKNOWN &&
      path_in_environment_root_list(*second, &roots, false, 0) != proof)
    return FACT_UNKNOWN;
  return proof;
}

typedef struct {
  const shell_dep_graph_t *graph;
  const shell_dep_cmd_t *cmd;
  const sg_effect_clause_t *clause;
  document_key_context_t *keys;
  sg_effect_operand_bytes_t cwd;
  fact_truth_t selected[SHELL_DEP_LAUNCH_FD_COUNT];
  fact_truth_t no_roots;
} workspace_aux_test_t;

/* A single winning root value sees the same book of surviving slots.
 * A possible fd or open mode cannot prove an outside capability. */
static SHELL_NONNULL(2) fact_truth_t
    test_workspace_auxiliary_value(sg_effect_operand_bytes_t value,
                                   const void *data) {
  const workspace_aux_test_t *test = data;
  launch_environment_root_list_t roots;
  fact_truth_t member = project_environment_root_list(
      value, test->cwd, test->clause->relative_environment_root, true, &roots);
  if (member != FACT_YES)
    return member == FACT_NO ? test->no_roots : member;
  effect_file_key_t scratch;
  for (uint32_t slot = 0; slot < SHELL_DEP_LAUNCH_FD_COUNT && member; ++slot) {
    if (test->selected[slot] == FACT_NO)
      continue;
    uint16_t file = test->cmd->launch_files[slot];
    fact_truth_t one = file == SHELL_DEP_LAUNCH_FILE_UNKNOWN
                           ? FACT_UNKNOWN
                           : path_in_environment_root_list(
                                 retained_document_key(test->graph, file - 1u,
                                                       test->keys, &scratch),
                                 &roots, false, 0);
    if (test->clause->kind == SG_EFFECT_AUX_FD_FILES_OUTSIDE_ENV_PATH_LIST &&
        one != FACT_UNKNOWN)
      one = one == FACT_YES ? FACT_NO : FACT_YES;
    if (one == FACT_NO && test->selected[slot] == FACT_UNKNOWN)
      one = FACT_UNKNOWN;
    if (one < member)
      member = one;
  }
  return member;
}

/* Both naming forms use one selection of live slots and one root grammar.
 * Check the vacuous case before a precedence walk can request an env row. */
static SHELL_NONNULL(1, 2, 3, 4, 6, 8, 9) fact_truth_t
    workspace_auxiliary_predicate(const env_flow_context_t *ctx,
                                  env_prefix_index_t *index,
                                  const shell_dep_cmd_t *cmd,
                                  const sg_effect_clause_t *clause,
                                  const shell_flow_env_alternatives_t *actual,
                                  document_key_context_t *keys, uint8_t owner,
                                  uint32_t *visits, sg_error_t *error,
                                  sg_effect_operand_bytes_t cwd) {
  workspace_aux_test_t test = {.graph = ctx->graph,
                               .cmd = cmd,
                               .clause = clause,
                               .keys = keys,
                               .cwd = cwd};
  fact_truth_t any = FACT_NO;
  for (uint32_t slot = 0; slot < SHELL_DEP_LAUNCH_FD_COUNT; ++slot) {
    test.selected[slot] = select_auxiliary_file(
        ctx->graph, cmd->launch_files[slot], clause, slot);
    if (test.selected[slot] > any)
      any = test.selected[slot];
  }
  if (any == FACT_NO)
    return FACT_YES;
  test.no_roots =
      any == FACT_YES &&
              clause->kind != SG_EFFECT_AUX_FD_FILES_OUTSIDE_ENV_PATH_LIST
          ? FACT_NO
          : FACT_UNKNOWN;
  /* Only the precedence branch passes a null alternatives argument. */
  if (!actual)
    return effective_env_winners_test(ctx, index, owner, visits, error,
                                      test_workspace_auxiliary_value, &test,
                                      true, test.no_roots, NULL);
  if (actual->opaque_value)
    return FACT_UNKNOWN;
  unsigned grades = actual->may_be_absent ? 1u << test.no_roots : 0u;
  for (uint8_t j = 0; j < actual->count && !(grades & (1u << FACT_UNKNOWN));
       ++j) {
    shell_flow_env_literal_t value = actual->literals[j];
    grades |= 1u << test_workspace_auxiliary_value(
                  (sg_effect_operand_bytes_t){value.data, value.length}, &test);
  }
  return grades == (1u << FACT_YES)  ? FACT_YES
         : grades == (1u << FACT_NO) ? FACT_NO
                                     : FACT_UNKNOWN;
}

static SHELL_NONNULL(1) fact_truth_t
    launch_value_predicate(const sg_effect_clause_t *clause,
                           sg_effect_operand_bytes_t bytes,
                           document_key_view_t path,
                           const document_key_view_t *other, const char *wanted,
                           size_t wanted_length) {
  sg_effect_kind_t kind = clause->kind;
  sg_effect_operand_bytes_t cwd = {wanted, wanted_length};
  if (kind == SG_EFFECT_COMMAND_EXECUTABLE_REQUEST_IN_ENV_PATH_LIST)
    return executable_in_environment_roots(path, bytes, cwd,
                                           clause->relative_environment_root);
  if (kind == SG_EFFECT_COMMAND_EXECUTABLE_REQUEST_IS_ENV_PATH ||
      kind == SG_EFFECT_COMMAND_FILE_IS_ENV_PATH ||
      kind == SG_EFFECT_COMMAND_STDIN_FILE_IS_ENV_PATH ||
      kind == SG_EFFECT_COMMAND_OUTPUT_FILE_IS_ENV_PATH ||
      kind == SG_EFFECT_COMMAND_AUX_FILE_IS_ENV_PATH) {
    launch_environment_root_t root =
        project_environment_root(bytes, cwd, clause->relative_environment_root);
    fact_truth_t match =
        launch_path_in_environment_scope(path, root, LAUNCH_PATH_EXACT, 0);
    return other && launch_path_in_environment_scope(
                        *other, root, LAUNCH_PATH_EXACT, 0) != match
               ? FACT_UNKNOWN
               : match;
  }
  if (protected_workspace_path_kind(kind)) {
    launch_environment_root_list_t roots;
    if (project_environment_root_list(bytes, cwd,
                                      clause->relative_environment_root, true,
                                      &roots) != FACT_YES)
      return FACT_UNKNOWN;
    fact_truth_t membership =
        path_in_environment_root_list(path, &roots, false, 0);
    if (other &&
        path_in_environment_root_list(*other, &roots, false, 0) != membership)
      return FACT_UNKNOWN;
    return membership == FACT_YES  ? FACT_NO
           : membership == FACT_NO ? FACT_YES
                                   : FACT_UNKNOWN;
  }
  bool list = env_workspace_single_path_list_kind(kind);
  if (other && clause->relative_environment_root &&
      env_workspace_cwd_kind(kind)) {
    /* The path being checked also anchors this root, so its two
     * projections are correlated even though the environment alternatives
     * are independent. Compare both pairings for this one value. */
    sg_effect_operand_bytes_t first_cwd = {path.path, path.length};
    sg_effect_operand_bytes_t other_cwd = {other->path, other->length};
    fact_truth_t first = launch_paths_in_environment_roots(
        path, NULL, bytes, first_cwd, true, list);
    return first == launch_paths_in_environment_roots(*other, NULL, bytes,
                                                      other_cwd, true, list)
               ? first
               : FACT_UNKNOWN;
  }
  if (other || list)
    return launch_paths_in_environment_roots(
        path, other, bytes, cwd, clause->relative_environment_root, list);
  if (env_workspace_kind(kind))
    return launch_path_in_environment_scope(
        path,
        project_environment_root(bytes, cwd, clause->relative_environment_root),
        kind == SG_EFFECT_COMMAND_EXECUTABLE_REQUEST_IN_ENV_TREE
            ? LAUNCH_PATH_STRICT_TREE
            : LAUNCH_PATH_TREE,
        0);
  if (env_path_list_kind(kind))
    return env_path_list_test(bytes, clause, wanted, wanted_length);
  return equal_operand_bytes(bytes, cwd) ? FACT_YES : FACT_NO;
}

/* Reduce a whole set of launch values before returning a grade. This is
 * the single-name counterpart to effective_env_winners_test. */
static SHELL_NONNULL(1, 2) fact_truth_t
    launch_env_values_test(const shell_flow_env_alternatives_t *actual,
                           effective_env_value_test_t test, const void *context,
                           fact_truth_t absence) {
  unsigned grades = (actual->may_be_absent ? 1u << absence : 0u) |
                    (actual->opaque_value ? 1u << FACT_UNKNOWN : 0u);
  for (uint8_t j = 0; j < actual->count && !(grades & (1u << FACT_UNKNOWN));
       ++j) {
    shell_flow_env_literal_t value = actual->literals[j];
    grades |= 1u << test((sg_effect_operand_bytes_t){value.data, value.length},
                         context);
  }
  return resolve_route_grades(grades);
}

typedef struct {
  const sg_effect_clause_t *clause;
  document_key_view_t path;
  const document_key_view_t *other;
  sg_effect_operand_bytes_t cwd;
} workspace_winner_t;

static SHELL_NONNULL(2) fact_truth_t
    test_workspace_winner(sg_effect_operand_bytes_t bytes, const void *data) {
  const workspace_winner_t *test = data;
  return launch_value_predicate(test->clause, bytes, test->path, test->other,
                                test->cwd.data, test->cwd.length);
}

static SHELL_NONNULL(1, 2) fact_truth_t
    launch_environment_predicate(const sg_effect_clause_t *clause,
                                 const shell_flow_env_alternatives_t *actual,
                                 document_key_view_t path,
                                 const document_key_view_t *other,
                                 const char *wanted, size_t wanted_length) {
  workspace_winner_t test = {clause, path, other, {wanted, wanted_length}};
  fact_truth_t absence =
      protected_workspace_path_kind(clause->kind) ? FACT_UNKNOWN : FACT_NO;
  return launch_env_values_test(actual, test_workspace_winner, &test, absence);
}

/* Root and descriptor summaries are independently widened. Test their
 * product rather than guessing that alternatives are correlated. This
 * scratch is acquired only when a compact multi-path witness is needed. */
static SHELL_NONNULL(1, 2, 3, 5) fact_truth_t workspace_binding_alternatives(
    const shell_dep_graph_t *graph, const sg_effect_clause_t *clause,
    const shell_flow_env_alternatives_t *roots, uint16_t alternatives,
    document_key_context_t *keys, sg_effect_operand_bytes_t cwd) {
  effect_file_key_t first_scratch, second_scratch;
  document_key_view_t first = retained_document_key(
      graph, (uint8_t)alternatives - 1u, keys, &first_scratch);
  uint8_t second = (uint8_t)(alternatives >> 8);
  if (!second)
    return launch_environment_predicate(clause, roots, first, NULL, cwd.data,
                                        cwd.length);
  document_key_view_t other =
      retained_document_key(graph, second - 1u, keys, &second_scratch);
  return launch_environment_predicate(clause, roots, first, &other, cwd.data,
                                      cwd.length);
}

typedef struct {
  workspace_winner_t lane[2];
} workspace_lanes_t;

static SHELL_NONNULL(2) fact_truth_t
    test_workspace_lanes(sg_effect_operand_bytes_t bytes, const void *data) {
  const workspace_lanes_t *paths = data;
  fact_truth_t first = test_workspace_winner(bytes, &paths->lane[0]);
  return first == test_workspace_winner(bytes, &paths->lane[1]) ? first
                                                                : FACT_UNKNOWN;
}

static SHELL_NONNULL(1, 2, 3, 5, 6, 7) fact_truth_t
    workspace_values_test(const env_flow_context_t *ctx,
                          env_prefix_index_t *index,
                          const sg_effect_clause_t *clause, uint8_t owner,
                          uint32_t *visits, sg_error_t *error,
                          effective_env_value_test_t test, const void *paths) {
  fact_truth_t absence =
      protected_workspace_path_kind(clause->kind) ? FACT_UNKNOWN : FACT_NO;
  if (clause->workspace_root_precedence)
    return effective_env_winners_test(ctx, index, owner, visits, error, test,
                                      paths, true, absence, NULL);
  const shell_dep_doc_t *local = index->latest[0][owner];
  if (!local && ctx->flow) {
    *error = prepare_env_row(ctx, index, 0, visits);
    if (*error != SG_OK)
      return FACT_UNKNOWN;
  }
  char storage[SG_EFFECT_MAX_OPERAND_TEXT];
  shell_flow_env_alternatives_t actual = launch_env_alternatives(
      local, index->active_inherited[0], owner, storage);
  return launch_env_values_test(&actual, test, paths, absence);
}

static SHELL_NONNULL(1, 2) sg_effect_operand_bytes_t
    workspace_lane_cwd(const shell_dep_graph_t *graph,
                       const sg_effect_clause_t *clause, uint32_t offset) {
  if (!clause->relative_environment_root)
    return (sg_effect_operand_bytes_t){0};
  const char *path = graph->cwd_buf.data + offset;
  size_t length = strlen(path);
  return valid_path_components(path, length, true)
             ? (sg_effect_operand_bytes_t){path, length}
             : (sg_effect_operand_bytes_t){0};
}

/* Two lexical CWDs require two request projections only when selected by
 * this policy. For each effective environment value, test the request and
 * its relative root under the same directory; do not align environment
 * rows with path lanes. */
static SHELL_NONNULL(1, 2, 3, 5, 6) fact_truth_t
    executable_workspace_alternatives(const env_flow_context_t *ctx,
                                      env_prefix_index_t *index,
                                      const sg_effect_clause_t *clause,
                                      uint8_t owner, uint32_t *visits,
                                      sg_error_t *error) {
  const shell_dep_graph_t *graph = ctx->graph;
  const shell_dep_cmd_t *cmd = &graph->nodes[owner].cmd;
  char word[SG_EFFECT_MAX_PATH + 1u];
  size_t word_length;
  fact_truth_t request =
      executable_request_word(cmd, false, word, &word_length);
  if (request == FACT_NO)
    return FACT_NO;
  char normalized[2][SG_EFFECT_MAX_PATH + 1u];
  workspace_lanes_t paths;
  bool rejected[2];
  for (unsigned lane = 0; lane < 2; lane++) {
    uint32_t offset = lane ? cmd->cwd_alternate - 1u : cmd->cwd_offset;
    size_t length;
    fact_truth_t grade = request;
    if (grade == FACT_YES)
      grade = executable_request_path(graph, word, word_length, offset, true,
                                      normalized[lane], &length);
    rejected[lane] = grade == FACT_NO;
    paths.lane[lane] = (workspace_winner_t){
        clause,
        grade == FACT_YES
            ? (document_key_view_t){normalized[lane], length, false}
            : (document_key_view_t){.length = FILE_KEY_UNKNOWN},
        NULL, workspace_lane_cwd(graph, clause, offset)};
  }
  if (rejected[0] && rejected[1])
    return FACT_NO;
  return workspace_values_test(ctx, index, clause, owner, visits, error,
                               test_workspace_lanes, &paths);
}

static SHELL_NONNULL(1, 2, 3, 5, 6, 7) fact_truth_t
    file_workspace_alternatives(const env_flow_context_t *ctx,
                                env_prefix_index_t *index,
                                const sg_effect_clause_t *clause, uint8_t owner,
                                uint32_t *visits, sg_error_t *error,
                                const file_projection_t *projection) {
  const shell_dep_graph_t *graph = ctx->graph;
  const shell_dep_cmd_t *cmd = &graph->nodes[owner].cmd;
  effect_file_key_t keys[2];
  workspace_lanes_t paths;
  for (unsigned lane = 0; lane < 2; lane++) {
    uint32_t offset = lane ? cmd->cwd_alternate - 1u : cmd->cwd_offset;
    paths.lane[lane] = (workspace_winner_t){
        clause, file_projection_in_cwd(graph, projection, offset, &keys[lane]),
        NULL, workspace_lane_cwd(graph, clause, offset)};
  }
  return workspace_values_test(ctx, index, clause, owner, visits, error,
                               test_workspace_lanes, &paths);
}

typedef struct {
  const sg_effect_clause_t *clause;
  document_key_view_t file[4];
  sg_effect_operand_bytes_t cwd[2];
  uint8_t root_lanes[4];
  unsigned file_count, cwd_count;
} workspace_descriptor_paths_t;

static SHELL_NONNULL(2) fact_truth_t
    test_workspace_descriptor_paths(sg_effect_operand_bytes_t bytes,
                                    const void *context) {
  const workspace_descriptor_paths_t *paths = context;
  unsigned grades = 0;
  for (unsigned i = 0; i < paths->file_count; i++)
    for (unsigned j = 0; j < paths->cwd_count; j++) {
      if (!(paths->root_lanes[i] & (1u << j)))
        continue;
      sg_effect_operand_bytes_t cwd = paths->cwd[j];
      fact_truth_t grade = launch_value_predicate(
          paths->clause, bytes, paths->file[i], NULL, cwd.data, cwd.length);
      grades |= 1u << grade;
      if (grade == FACT_UNKNOWN || (grades & (grades - 1u)))
        return FACT_UNKNOWN;
    }
  return resolve_route_grades(grades);
}

/* Retained opens can survive beyond their original command. Their own
 * lexical paths and the launch's effective relative roots form independent
 * covers unless a separate fact binds their evaluation phases. */
static SHELL_NONNULL(1, 2, 3, 6, 7, 8, 9) fact_truth_t
    descriptor_workspace_cover(const env_flow_context_t *ctx,
                               env_prefix_index_t *index,
                               const sg_effect_clause_t *clause, uint8_t owner,
                               uint16_t documents, document_key_context_t *keys,
                               uint32_t *visits, sg_error_t *error,
                               setup_open_index_t *opens) {
  const shell_dep_graph_t *graph = ctx->graph;
  const shell_dep_cmd_t *cmd = &graph->nodes[owner].cmd;
  workspace_descriptor_paths_t paths = {.clause = clause, .cwd_count = 1};
  if (clause->relative_environment_root) {
    paths.cwd[0] = canonical_command_cwd(graph, cmd);
    if (cmd->cwd_alternate) {
      paths.cwd[0] = workspace_lane_cwd(graph, clause, cmd->cwd_offset);
      paths.cwd[1] = workspace_lane_cwd(graph, clause, cmd->cwd_alternate - 1u);
      paths.cwd_count = 2;
    }
  }
  if (paths.cwd_count == 2 && ctx->flow) {
    bool output = (env_workspace_output_kind(clause->kind) ||
                   clause->kind == SG_EFFECT_COMMAND_AUX_FILE_IS_ENV_PATH) &&
                  graph->output_opens_captured;
    bool input = (env_workspace_input_kind(clause->kind) ||
                  clause->kind == SG_EFFECT_COMMAND_AUX_FILE_IS_ENV_PATH) &&
                 graph->input_opens_captured;
    unsigned scans =
        input ? (!opens->ready + !opens->input_ready) : output && !opens->ready;
    if (scans * graph->edge_count > SG_EFFECT_MAX_VISITS - *visits) {
      *error = SG_ERR_TRUNC;
      return FACT_UNKNOWN;
    }
    *visits += scans * graph->edge_count;
    if (input)
      index_input_opens(graph, ctx->reachable, opens);
    else if (output)
      index_setup_opens(graph, ctx->reachable, opens);
  }
  uint8_t all_roots = (uint8_t)((1u << paths.cwd_count) - 1u);
  effect_file_key_t scratch[4];
  for (uint16_t pending = documents; pending; pending >>= 8) {
    uint32_t id = (uint8_t)pending - 1u;
    original_file_cover_t cover =
        original_file_cover(graph, id, keys, &scratch[paths.file_count]);
    /* Match lane identities, not array positions. A binding from another
     * owner keeps the product even if its widened directory set is equal. */
    bool same_phase = paths.cwd_count == 2 &&
                      original_cover_matches_launch(
                          &cover, cmd, opens->original_owner, id, owner);
    for (unsigned j = 0; j < cover.count; j++) {
      unsigned at = paths.file_count++;
      paths.file[at] = cover.file[j];
      paths.root_lanes[at] =
          same_phase ? (uint8_t)(cover.cwd[j] == cmd->cwd_offset ? 1u : 2u)
                     : all_roots;
    }
  }
  return workspace_values_test(ctx, index, clause, owner, visits, error,
                               test_workspace_descriptor_paths, &paths);
}

static SHELL_NONNULL(1) bool descriptor_needs_workspace_cover(
    const shell_dep_graph_t *graph, uint16_t docs, bool split_roots) {
  if (!docs || docs == UINT16_MAX)
    return false;
  return split_roots || graph->nodes[(uint8_t)docs - 1u].doc.cwd_alternate ||
         ((docs >> 8) && graph->nodes[(docs >> 8) - 1u].doc.cwd_alternate);
}

/* Retain each descriptor alternative for this owner only. As with a
 * single environment name, the independent path and setting choices are
 * checked as a product, not correlated by their array positions. */
static SHELL_NONNULL(1, 2, 3, 8, 9, 10) fact_truth_t workspace_winners_test(
    const env_flow_context_t *ctx, env_prefix_index_t *index,
    const sg_effect_clause_t *clause, uint8_t owner, document_key_view_t path,
    const document_key_view_t *other_path, uint16_t alternatives,
    document_key_context_t *keys, uint32_t *visits, sg_error_t *error,
    sg_effect_operand_bytes_t cwd) {
  effect_file_key_t first_scratch, second_scratch;
  document_key_view_t other;
  workspace_winner_t test = {clause, path, other_path, cwd};
  if (alternatives && alternatives != UINT16_MAX) {
    test.path = retained_document_key(ctx->graph, (uint8_t)alternatives - 1u,
                                      keys, &first_scratch);
    uint8_t second = (uint8_t)(alternatives >> 8);
    if (second) {
      other =
          retained_document_key(ctx->graph, second - 1u, keys, &second_scratch);
      test.other = &other;
    }
  }
  return effective_env_winners_test(
      ctx, index, owner, visits, error, test_workspace_winner, &test, true,
      protected_workspace_path_kind(clause->kind) ? FACT_UNKNOWN : FACT_NO,
      NULL);
}

/* Keep complete root alternatives separate. One root list may reject
 * one field while another rejects a different field; neither supplies
 * roots to the other. Resolve each requested path once for all values. */
typedef struct {
  launch_environment_root_list_t roots;
  fact_truth_t validity, result;
} batch_workspace_root_t;

enum workspace_tail_relation {
  WORKSPACE_TAIL_TREE,
  WORKSPACE_TAIL_EXACT,
  WORKSPACE_TAIL_OUTSIDE,
};

static enum workspace_tail_relation
workspace_tail_relation(sg_effect_kind_t kind) {
  return (kind == SG_EFFECT_COMMAND_FILE_TAIL_IS_ENV_PATH ||
          kind == SG_EFFECT_COMMAND_HELPER_EXECUTABLE_IS_ENV_PATH)
             ? WORKSPACE_TAIL_EXACT
         : (kind == SG_EFFECT_COMMAND_FILE_TAIL_OUTSIDE_ENV_PATH_LIST ||
            kind == SG_EFFECT_COMMAND_HELPER_FILE_TAIL_OUTSIDE_ENV_PATH_LIST)
             ? WORKSPACE_TAIL_OUTSIDE
             : WORKSPACE_TAIL_TREE;
}

static bool workspace_tail_root_list(sg_effect_kind_t kind) {
  return helper_workspace_tail_kind(kind) ||
         kind == SG_EFFECT_COMMAND_HELPER_EXECUTABLE_IN_ENV_PATH_LIST ||
         kind == SG_EFFECT_COMMAND_FILE_TAIL_IN_ENV_PATH_LIST ||
         kind == SG_EFFECT_COMMAND_FILE_TAIL_OUTSIDE_ENV_PATH_LIST;
}

static SHELL_NONNULL(1, 2, 3, 4, 7, 8, 9) fact_truth_t
    scan_workspace_tail(const shell_dep_graph_t *graph,
                        const shell_dep_cmd_t *cmd, path_tail_t *tail,
                        batch_workspace_root_t *declared, uint8_t count,
                        bool absent, uint32_t *visits, sg_error_t *error,
                        const sg_effect_clause_t *clause,
                        uint32_t anchored_cwd) {
  enum workspace_tail_relation relation = workspace_tail_relation(clause->kind);
  bool executable = helper_workspace_executable_kind(clause->kind);
  uint8_t active = 0;
  for (uint8_t j = 0; j < count; ++j)
    active += declared[j].validity == FACT_YES;
  shell_dep_doc_t doc;
  fact_truth_t field;
  while (active && (field = path_tail_next(tail, cmd, &doc)) != FACT_NO) {
    if (++*visits > SG_EFFECT_MAX_VISITS) {
      *error = SG_ERR_TRUNC;
      return FACT_UNKNOWN;
    }
    if (field == FACT_YES && anchored_cwd != UINT32_MAX) {
      doc.cwd_offset = anchored_cwd;
      doc.cwd_known = doc.cwd_absolute = true;
    }
    effect_file_key_t key;
    fact_truth_t identity = FACT_YES;
    if (executable && field == FACT_YES) {
      key.length = FILE_KEY_UNKNOWN;
      key.has_parent_component = false;
      if (doc.value[0] == '/' ||
          (clause->operand_model->helper_file_relative_to_invocation &&
           memchr(doc.value, '/', doc.value_len)))
        identity = executable_request_path(graph, doc.value, doc.value_len,
                                           doc.cwd_offset, doc.cwd_absolute,
                                           key.bytes, &key.length);
      else
        identity = FACT_UNKNOWN;
    } else {
      key.length = FILE_KEY_UNREAD;
      resolve_file_key(graph, field == FACT_YES ? &doc : NULL, &key);
    }
    document_key_view_t file = {key.bytes, key.length,
                                key.has_parent_component};
    for (uint8_t j = 0; j < count; ++j) {
      batch_workspace_root_t *entry = &declared[j];
      if (entry->result == FACT_NO || entry->validity != FACT_YES)
        continue;
      fact_truth_t contained =
          identity != FACT_YES ? identity
          : relation == WORKSPACE_TAIL_EXACT
              ? launch_path_in_environment_scope(file, entry->roots.members[0],
                                                 LAUNCH_PATH_EXACT, 0)
              : path_in_environment_root_list(
                    file, &entry->roots, executable || clause->path_tail_strict,
                    clause->maximum_path_tail_depth);
      fact_truth_t field_pass = contained;
      if (relation == WORKSPACE_TAIL_OUTSIDE && contained != FACT_UNKNOWN)
        field_pass = contained == FACT_YES ? FACT_NO : FACT_YES;
      if (field_pass < entry->result)
        entry->result = field_pass;
      active -= field_pass == FACT_NO;
    }
  }
  bool outside = relation == WORKSPACE_TAIL_OUTSIDE;
  unsigned grades = absent ? 1u << (outside ? FACT_UNKNOWN : FACT_NO) : 0u;
  for (uint8_t j = 0; j < count; ++j)
    grades |= 1u << (outside && declared[j].validity != FACT_YES
                         ? FACT_UNKNOWN
                         : declared[j].result);
  return grades == (1u << FACT_YES)  ? FACT_YES
         : grades == (1u << FACT_NO) ? FACT_NO
                                     : FACT_UNKNOWN;
}

static SHELL_NONNULL(1) void prepare_batch_workspace_root(
    batch_workspace_root_t *entry, sg_effect_operand_bytes_t bytes,
    sg_effect_operand_bytes_t cwd, bool relative_enabled, bool lists) {
  entry->validity = project_environment_root_list(bytes, cwd, relative_enabled,
                                                  lists, &entry->roots);
  entry->result = entry->validity;
}

enum {
  WORKSPACE_WINNER_CAP = ENV_PREFIX_WIDTH * SHELL_FLOW_ENV_ALTERNATIVE_COUNT
};
_Static_assert(WORKSPACE_WINNER_CAP <= UINT8_MAX, "workspace winner count");
_Static_assert(SHELL_FLOW_ENV_LITERAL_BYTES <= SG_EFFECT_MAX_OPERAND_TEXT,
               "workspace snapshots fit both sources of literal bytes");

/* A winner's spans belong to this operation and are not paired by their
 * index with lexical working directories. For each directory, use the same
 * full set of possible values and resolve each field once in that directory. */
static SHELL_NONNULL(1, 2, 3, 4, 5, 8, 9) fact_truth_t
    workspace_tail_values(const shell_dep_graph_t *graph,
                          const shell_dep_cmd_t *cmd,
                          const sg_effect_clause_t *clause,
                          const sg_effect_operand_bytes_t *roots,
                          const path_tail_t *tail, uint8_t count, bool absent,
                          uint32_t *visits, sg_error_t *error) {
  batch_workspace_root_t declared[WORKSPACE_WINNER_CAP];
  bool relative = clause->relative_environment_root;
  bool lists = workspace_tail_root_list(clause->kind);
  fact_truth_t first = FACT_UNKNOWN;
  for (unsigned lane = 0; lane < 1u + !!cmd->cwd_alternate; lane++) {
    uint32_t offset = cmd->cwd_alternate
                          ? lane ? cmd->cwd_alternate - 1u : cmd->cwd_offset
                          : UINT32_MAX;
    sg_effect_operand_bytes_t cwd = {0};
    if (relative)
      cwd = offset == UINT32_MAX ? canonical_command_cwd(graph, cmd)
                                 : workspace_lane_cwd(graph, clause, offset);
    for (uint8_t j = 0; j < count; ++j)
      prepare_batch_workspace_root(&declared[j], roots[j], cwd, relative,
                                   lists);
    path_tail_t cursor = *tail;
    fact_truth_t proof =
        scan_workspace_tail(graph, cmd, &cursor, declared, count, absent,
                            visits, error, clause, offset);
    if (proof == FACT_UNKNOWN || !cmd->cwd_alternate)
      return proof;
    if (lane)
      return first == proof ? proof : FACT_UNKNOWN;
    first = proof;
  }
  return first;
}

static SHELL_NONNULL(1, 2, 3, 4, 5, 6, 7) fact_truth_t workspace_tail_predicate(
    const shell_dep_graph_t *graph, const shell_dep_cmd_t *cmd,
    const shell_flow_env_alternatives_t *roots, const path_tail_t *tail,
    uint32_t *visits, sg_error_t *error, const sg_effect_clause_t *clause) {
  if (roots->opaque_value)
    return FACT_UNKNOWN;
  sg_effect_operand_bytes_t values[SHELL_FLOW_ENV_ALTERNATIVE_COUNT];
  for (uint8_t j = 0; j < roots->count; ++j) {
    shell_flow_env_literal_t root = roots->literals[j];
    values[j] = (sg_effect_operand_bytes_t){root.data, root.length};
  }
  return workspace_tail_values(graph, cmd, clause, values, tail, roots->count,
                               roots->may_be_absent, visits, error);
}

typedef struct {
  uint8_t count;
  char bytes[WORKSPACE_WINNER_CAP][SG_EFFECT_MAX_OPERAND_TEXT];
  sg_effect_operand_bytes_t values[WORKSPACE_WINNER_CAP];
} workspace_tail_winners_t;

typedef struct {
  workspace_tail_winners_t *winners;
} collect_workspace_roots_t;

static SHELL_NONNULL(2) fact_truth_t
    collect_workspace_winner(sg_effect_operand_bytes_t bytes,
                             const void *data) {
  const collect_workspace_roots_t *options = data;
  workspace_tail_winners_t *winners = options->winners;
  uint8_t at = winners->count++;
  /* The bounded walk calls at most once per candidate in each row. Local
   * assignment bytes must be copied before that row reuses its scratch. */
  if (bytes.length)
    memcpy(winners->bytes[at], bytes.data, bytes.length);
  winners->values[at] =
      (sg_effect_operand_bytes_t){winners->bytes[at], bytes.length};
  return FACT_YES;
}

static SHELL_NONNULL(1, 2, 3, 4, 5, 7, 8) fact_truth_t
    workspace_tail_precedence(const env_flow_context_t *ctx,
                              env_prefix_index_t *index,
                              const shell_dep_cmd_t *cmd,
                              const sg_effect_clause_t *clause,
                              const path_tail_t *tail, uint8_t owner,
                              uint32_t *visits, sg_error_t *error) {
  workspace_tail_winners_t winners;
  winners.count = 0;
  bool absent = false;
  collect_workspace_roots_t options = {&winners};
  if (effective_env_winners_test(ctx, index, owner, visits, error,
                                 collect_workspace_winner, &options, true,
                                 FACT_YES, &absent) != FACT_YES)
    return FACT_UNKNOWN;
  return workspace_tail_values(ctx->graph, cmd, clause, winners.values, tail,
                               winners.count, absent, visits, error);
}

/* A suffix needs its own framing scratch only when this policy selects it.
 * Do not grow the stack frame of the usual unary environment checks. */
static SHELL_NONNULL(1, 2, 3, 4, 6, 7) fact_truth_t
    workspace_tail_violation(const env_flow_context_t *ctx,
                             env_prefix_index_t *index,
                             const sg_effect_clause_t *clause,
                             command_subject_index_t *subjects, uint8_t owner,
                             uint32_t *visits, sg_error_t *error) {
  const shell_dep_node_t *node = &ctx->graph->nodes[owner];
  operand_storage_t operands;
  unsigned char argv[EFFECT_ARGV_CAPACITY];
  path_tail_t tail;
  fact_truth_t subject = select_file_tail(node, clause, &operands, subjects,
                                          argv, &tail, error, NULL);
  if (*error != SG_OK || subject != FACT_YES)
    return subject;
  if (clause->workspace_root_precedence)
    return requirement_violation(
        subject, workspace_tail_precedence(ctx, index, &node->cmd, clause,
                                           &tail, owner, visits, error));
  const shell_dep_doc_t *local = index->latest[0][owner];
  if (!local && ctx->flow) {
    *error = prepare_env_row(ctx, index, 0, visits);
    if (*error != SG_OK)
      return FACT_UNKNOWN;
  }
  char storage[SG_EFFECT_MAX_OPERAND_TEXT];
  shell_flow_env_alternatives_t roots = launch_env_alternatives(
      local, index->active_inherited[0], owner, storage);
  return requirement_violation(
      subject, workspace_tail_predicate(ctx->graph, &node->cmd, &roots, &tail,
                                        visits, error, clause));
}
/* Each candidate consumes one visit even when its peer proof is cached.
 * Select at most one witness per source, upgrading possible to certain.
 * Missing edges do not invent a peer or assert that bytes were emitted. */
static SHELL_NONNULL(1, 2, 3, 4, 5) sg_error_t
    prepare_environment_pipe(const env_flow_context_t *ctx,
                             const sg_effect_clause_t *scope,
                             pipe_endpoint_index_t *pipes,
                             command_subject_index_t *subjects,
                             uint32_t *visits) {
  const shell_dep_graph_t *graph = ctx->graph;
  pipe_endpoint_prepare(graph, pipes);
  bool reverse = scope->kind == SG_EFFECT_COMMAND_STDIN_PIPE_FROM;
  uint8_t lane = (uint8_t)policy_pipe_output_lane(scope);
  uint16_t count = pipes->streams.count[lane];
  if (count > SG_EFFECT_MAX_VISITS - *visits)
    return SG_ERR_TRUNC;
  *visits += count;
  if (pipes->environment_ready &&
      pipes->environment_peer == scope->peer_policy &&
      pipes->environment_lane == lane && pipes->environment_reverse == reverse)
    return SG_OK;
  pipes->environment_peer = scope->peer_policy;
  pipes->environment_ready = true;
  pipes->environment_lane = lane;
  pipes->environment_reverse = reverse;
  memset(pipes->environment_edge, 0,
         graph->node_count * sizeof(*pipes->environment_edge));
  for (uint16_t pos = 0; pos < count; ++pos) {
    uint16_t id = shell_dep_pipe_stream_edge(&pipes->streams, lane, pos);
    const shell_dep_edge_t *edge = &graph->edges[id];
    uint32_t owner = reverse ? edge->to : edge->from;
    uint32_t other = reverse ? edge->from : edge->to;
    uint16_t *old = &pipes->environment_edge[owner];
    if ((*old && !(*old & ENV_PIPE_SCOPE_UNKNOWN)) ||
        (ctx->reachable && (shell_flow_command_invocation_status(
                                ctx->reachable, (uint8_t)edge->to) ==
                                SHELL_FLOW_INVOCATION_UNREACHED ||
                            shell_flow_command_invocation_status(
                                ctx->reachable, (uint8_t)edge->from) ==
                                SHELL_FLOW_INVOCATION_UNREACHED)))
      continue;
    sg_error_t error = SG_OK;
    fact_truth_t peer = memoized_command_test(subjects, &graph->nodes[other],
                                              scope->peer_policy, &error);
    if (error != SG_OK)
      return error;
    if (peer == FACT_NO)
      continue;
    if (graph->status & SHELL_DEP_STATUS_UNRESOLVED_ARITHMETIC)
      peer = FACT_UNKNOWN;
    if (!*old || peer == FACT_YES)
      *old = (uint16_t)((id + 1u) |
                        (peer == FACT_UNKNOWN ? ENV_PIPE_SCOPE_UNKNOWN : 0));
  }
  return SG_OK;
}

/* A NULL owner index retains every represented command candidate. */
static SHELL_NONNULL(1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12) sg_error_t
    eval_required_env(const sg_effect_step_t *step,
                      const env_flow_context_t *ctx, env_prefix_index_t *index,
                      command_subject_index_t *subjects, uint32_t *visits,
                      sg_effect_result_t *best, int *rank, bool *decided,
                      file_projection_cache_t *file_cache,
                      pipe_endpoint_index_t *pipes, setup_open_index_t *opens,
                      argv_property_memo_t *forms) {
  const shell_dep_graph_t *graph = ctx->graph;
  const shell_flow_graph_t *flow = ctx->flow;
  const shell_flow_command_index_t *reachable = ctx->reachable;
  const sg_effect_clause_t *c = &step->rule.first;
  bool report = c->kind == SG_EFFECT_EXPORT_REPORT_ENV_ABSENT;
  bool need_absence = env_absence_kind(c->kind);
  bool workspace = env_workspace_kind(c->kind);
  bool cwd_path_list = cwd_env_path_list_kind(c->kind);
  bool has_operand = env_workspace_operand_kind(c->kind);
  operand_storage_t operands;
  bool proof_only = step->rule.action == SG_EFFECT_DENY_IF;
  bool profile = effective_env_profile_kind(c->kind);
  const char *value = NULL;
  size_t value_length = 0;
  sg_error_t error;
  bool pipe_scope = environment_pipe_kind(step->rule.second.kind);
  bool helper_scope = helper_environment_scope_rule(&step->rule);
  if (pipe_scope) {
    error = prepare_environment_pipe(ctx, &step->rule.second, pipes, subjects,
                                     visits);
    if (error != SG_OK)
      return error;
  }
  if (profile) {
    sg_effect_operand_bytes_t names[ENV_PREFIX_WIDTH];
    value = compiled_env_profile(step, c->environment_precedence, names) + 1u;
    value_length = c->environment_precedence_length -
                   (size_t)(value - c->environment_precedence);
    error = prepare_effective_profile(
        step, graph, names, index,
        (setting_test_t){
            .kind = c->kind == SG_EFFECT_COMMAND_ENV_EFFECTIVE_PRECEDENCE_IN_SET
                        ? SETTING_SET
                        : SETTING_LITERAL,
            .bytes = {value, value_length}},
        visits, FACT_UNKNOWN, false);
  } else if (c->workspace_root_precedence) {
    sg_effect_operand_bytes_t names[ENV_PREFIX_WIDTH];
    compiled_env_profile(step, c->environment_precedence, names);
    error =
        index_env_profile(graph, names, step->env_profile_count, index, visits);
  } else {
    bool name_only = need_absence || workspace || cwd_path_list;
    const char *name =
        name_only ? c->environment_name : c->environment_assignment;
    size_t name_length = step->env_name_length;
    if (!name_only) {
      value = name + name_length + 1u;
      value_length = c->environment_assignment_length - name_length - 1u;
    }
    error = index_env_prefixes(graph, name, name_length, index, visits);
  }
  if (error != SG_OK)
    return error;
  const env_inherited_entry_t *inherited = NULL;
  bool effective =
      exact_env_kind(c->kind) && !profile && !c->workspace_root_precedence;
  bool presence_only = need_absence && proof_only && !report;
  if (presence_only && flow) {
    error = prepare_env_row(ctx, index, 0, visits);
    if (error != SG_OK)
      return error;
    inherited = index->active_inherited[0];
  }
  if (presence_only)
    prepare_env_presence(flow, reachable, index, inherited, graph->node_count);
  uint32_t next = 0;
  while (next < graph->node_count) {
    uint32_t i = presence_only
                     ? charge_effect_owner(shell_flow_owner_next(
                                               &index->presence, (uint8_t)next),
                                           graph->node_count, &next, visits)
                     : next_effect_owner(pipe_scope ? NULL : reachable,
                                         graph->node_count, &next, visits);
    if (i == EFFECT_OWNER_LIMIT)
      return SG_ERR_TRUNC;
    if (i == EFFECT_OWNER_END)
      return SG_OK;
    const shell_dep_node_t *node = &graph->nodes[i];
    if (node->type != SHELL_NODE_CMD ||
        node->cmd.kind != SHELL_COMMAND_SIMPLE || !node->cmd.token_count ||
        (report && node->cmd.status_env != SHELL_DEP_ENV_EXPORT_REPORT))
      continue;
    fact_truth_t scope = FACT_YES;
    uint32_t edge = UINT32_MAX;
    uint32_t peer = UINT32_MAX;
    if (pipe_scope) {
      uint16_t witness = pipes->environment_edge[i];
      if (!witness || (proof_only && (witness & ENV_PIPE_SCOPE_UNKNOWN)))
        continue;
      scope = witness & ENV_PIPE_SCOPE_UNKNOWN ? FACT_UNKNOWN : FACT_YES;
      edge = (uint32_t)(witness & ~ENV_PIPE_SCOPE_UNKNOWN) - 1u;
      peer = pipes->environment_reverse ? graph->edges[edge].from
                                        : graph->edges[edge].to;
    } else if (helper_scope) {
      scope = memoized_declared_helper_scope(forms, &step->rule.second, node, i,
                                             &operands, &error, subjects);
      if (error != SG_OK)
        return error;
      if (scope == FACT_NO || (proof_only && scope == FACT_UNKNOWN))
        continue;
    } else if (need_absence && step->rule.second.kind != SG_EFFECT_NONE) {
      scope =
          property_test(graph, &step->rule.second, i, subjects->document_keys);
      if (scope == FACT_NO || (proof_only && scope == FACT_UNKNOWN))
        continue;
    }
    bool executable_choices =
        node->cmd.cwd_alternate && executable_environment_roots_kind(c->kind);
    if (executable_choices || env_workspace_tail_kind(c->kind)) {
      fact_truth_t violation;
      if (executable_choices) {
        fact_truth_t subject =
            memoized_command_test(subjects, node, c->owner_policy, &error);
        if (error != SG_OK)
          return error;
        if (subject == FACT_NO)
          continue;
        violation = requirement_violation(
            subject, executable_workspace_alternatives(
                         ctx, index, c, (uint8_t)i, visits, &error));
      } else {
        violation = workspace_tail_violation(ctx, index, c, subjects,
                                             (uint8_t)i, visits, &error);
      }
      if (error != SG_OK)
        return error;
      if (violation == FACT_YES && scope == FACT_UNKNOWN)
        violation = FACT_UNKNOWN;
      if (!proof_only || violation == FACT_YES)
        consider(best, rank, step, violation, edge, UINT32_MAX, i, peer);
      if (violation == FACT_YES) {
        *decided = true;
        return SG_OK;
      }
      continue;
    }
    fact_truth_t subject = FACT_UNKNOWN;
    bool need_row = !presence_only && (need_absence || effective) && flow &&
                    !inherited && (report || !index->latest[0][i]);
    document_key_view_t path = {.length = FILE_KEY_UNKNOWN};
    document_key_view_t second_path;
    const document_key_view_t *other_path = NULL;
    effect_file_key_t scratch;
    bool path_disproved = false;
    fact_truth_t mode = FACT_YES;
    file_projection_t projected;
    bool operand_choices = has_operand && node->cmd.cwd_alternate;
    if (has_operand) {
      projected = memo_file_projection(graph, c->operand_model, i, &operands,
                                       &scratch, &error, subjects, file_cache);
      if (error != SG_OK)
        return error;
      if (projected.outside)
        continue;
      path = (document_key_view_t){projected.path, projected.length,
                                   projected.parent};
      subject =
          modeled_operand_subject(node, c, projected.shape, &error, subjects);
      if (error != SG_OK)
        return error;
      if (subject == FACT_NO)
        continue;
    } else if (env_workspace_cwd_kind(c->kind)) {
      if (node->cmd.cwd_alternate) {
        const char *first = graph->cwd_buf.data + node->cmd.cwd_offset;
        const char *other = graph->cwd_buf.data + node->cmd.cwd_alternate - 1u;
        size_t first_len = strlen(first), other_len = strlen(other);
        if (valid_path_components(first, first_len, true) &&
            valid_path_components(other, other_len, true)) {
          path = (document_key_view_t){first, first_len, false};
          second_path = (document_key_view_t){other, other_len, false};
          other_path = &second_path;
        }
      } else {
        sg_effect_operand_bytes_t cwd = command_cwd_bytes(graph, &node->cmd);
        if (cwd.data && valid_path_components(cwd.data, cwd.length, true))
          path = (document_key_view_t){cwd.data, cwd.length, false};
      }
    } else if (executable_environment_roots_kind(c->kind)) {
      size_t length;
      fact_truth_t request = executable_request_identity(
          graph, &node->cmd, false, scratch.bytes, &length);
      path_disproved = request == FACT_NO;
      if (request == FACT_YES)
        path = (document_key_view_t){scratch.bytes, length, false};
    }
    uint16_t path_alternatives = 0, descriptor_documents = 0;
    bool input_workspace = env_workspace_input_kind(c->kind);
    if (input_workspace || env_workspace_output_kind(c->kind)) {
      uint16_t file =
          input_workspace
              ? common_launch_input_document(&node->cmd)
              : node->cmd.launch_output_files[c->output_descriptor - 1u];
      /* An inherited standard descriptor has no represented pathname,
       * but may still designate a protected file. A closed descriptor,
       * local pipe, or inline document is distinguishable from inheritance. */
      if (file == SHELL_DEP_LAUNCH_FILE_NONE &&
          protected_workspace_path_kind(c->kind)) {
        bool inherits =
            input_workspace
                ? (node->cmd.launch_stdin_routes &
                   SHELL_DEP_LAUNCH_STDIN_INHERITED) != 0
                : (node->cmd.launch_output_modes[c->output_descriptor - 1u] &
                   SHELL_DEP_LAUNCH_WRITE_INHERITED) != 0;
        if (!inherits)
          continue;
        file = SHELL_DEP_LAUNCH_FILE_UNKNOWN;
      }
      path_disproved = file == SHELL_DEP_LAUNCH_FILE_NONE;
      if (file && !path_disproved)
        path = retained_document_key(graph, file - 1u, subjects->document_keys,
                                     &scratch);
      else if (!path_disproved)
        path_alternatives = input_workspace
                                ? whole_launch_stdin_pair(&node->cmd)
                                : whole_launch_output_pair(
                                      &node->cmd, c->output_descriptor - 1u);
      descriptor_documents = launch_binding_documents(file, path_alternatives);
    }
    if (c->kind == SG_EFFECT_COMMAND_AUX_FILE_IS_ENV_PATH) {
      uint32_t slot = c->auxiliary_descriptor - SHELL_DEP_LAUNCH_FD_FIRST;
      uint16_t file = node->cmd.launch_files[slot];
      descriptor_documents = launch_binding_documents(file, 0);
      mode = select_auxiliary_file(graph, file, c, slot);
      path_disproved = mode == FACT_NO;
      if (!path_disproved && file != SHELL_DEP_LAUNCH_FILE_UNKNOWN)
        path = retained_document_key(graph, file - 1u, subjects->document_keys,
                                     &scratch);
    }
    if (env_workspace_output_mode_kind(c->kind)) {
      mode = output_open_mode_test(&node->cmd, c);
      path_disproved |= mode == FACT_NO;
    }
    if (path_disproved)
      need_row = false;
    if (!has_operand && (profile || need_row ||
                         (!path_disproved && c->workspace_root_precedence))) {
      subject = memoized_command_test(subjects, node, c->owner_policy, &error);
      if (error != SG_OK)
        return error;
      if (subject == FACT_NO)
        continue;
    }
    bool descriptor_cover =
        !path_disproved &&
        descriptor_needs_workspace_cover(graph, descriptor_documents,
                                         node->cmd.cwd_alternate &&
                                             c->relative_environment_root);
    if (need_row && !operand_choices && !descriptor_cover) {
      error = prepare_env_row(ctx, index, 0, visits);
      if (error != SG_OK)
        return error;
      inherited = index->active_inherited[0];
    }
    fact_truth_t predicate;
    if (path_disproved) {
      predicate = FACT_NO;
    } else if (descriptor_cover) {
      predicate = descriptor_workspace_cover(
          ctx, index, c, (uint8_t)i, descriptor_documents,
          subjects->document_keys, visits, &error, opens);
      if (error != SG_OK)
        return error;
    } else if (operand_choices) {
      predicate = file_workspace_alternatives(ctx, index, c, (uint8_t)i, visits,
                                              &error, &projected);
      if (error != SG_OK)
        return error;
    } else if (profile) {
      predicate = memoized_effective_profile_test(ctx, index, (uint8_t)i,
                                                  visits, &error);
      if (error != SG_OK)
        return error;
    } else if (presence_only) {
      predicate = FACT_NO;
    } else if (need_absence) {
      uint8_t state = report ? inherited_env_state(index, inherited, i)
                             : launch_env_state(index, inherited, i);
      predicate = state == SHELL_FLOW_ENV_ABSENT    ? FACT_YES
                  : state == SHELL_FLOW_ENV_PRESENT ? FACT_NO
                                                    : FACT_UNKNOWN;
    } else if (c->workspace_root_precedence) {
      sg_effect_operand_bytes_t cwd =
          c->relative_environment_root
              ? canonical_command_cwd(graph, &node->cmd)
              : (sg_effect_operand_bytes_t){0};
      predicate =
          env_workspace_auxiliary_list_kind(c->kind)
              ? workspace_auxiliary_predicate(ctx, index, &node->cmd, c, NULL,
                                              subjects->document_keys,
                                              (uint8_t)i, visits, &error, cwd)
              : workspace_winners_test(ctx, index, c, (uint8_t)i, path,
                                       other_path, path_alternatives,
                                       subjects->document_keys, visits, &error,
                                       cwd);
      if (error != SG_OK)
        return error;
    } else {
      char storage[SG_EFFECT_MAX_OPERAND_TEXT];
      shell_flow_env_alternatives_t actual = launch_env_alternatives(
          index->latest[0][i], inherited, (uint8_t)i, storage);
      sg_effect_operand_bytes_t wanted = {value, value_length};
      if (cwd_path_list || c->relative_environment_root)
        wanted = canonical_command_cwd(graph, &node->cmd);
      predicate =
          env_workspace_auxiliary_list_kind(c->kind)
              ? workspace_auxiliary_predicate(
                    ctx, index, &node->cmd, c, &actual, subjects->document_keys,
                    (uint8_t)i, visits, &error, wanted)
          : path_alternatives && path_alternatives != UINT16_MAX
              ? workspace_binding_alternatives(graph, c, &actual,
                                               path_alternatives,
                                               subjects->document_keys, wanted)
              : launch_environment_predicate(c, &actual, path, other_path,
                                             wanted.data, wanted.length);
    }
    if (mode < predicate)
      predicate = mode;
    if (predicate == FACT_YES || (proof_only && predicate != FACT_NO))
      continue;
    if (!has_operand && !profile && !need_row) {
      subject = memoized_command_test(subjects, node, c->owner_policy, &error);
      if (error != SG_OK)
        return error;
      if (subject == FACT_NO)
        continue;
    }
    fact_truth_t violation =
        subject == FACT_YES && predicate == FACT_NO && scope == FACT_YES
            ? FACT_YES
            : FACT_UNKNOWN;
    consider(best, rank, step, violation, edge, UINT32_MAX, i, peer);
    if (violation == FACT_YES) {
      *decided = true;
      return SG_OK;
    }
  }
  return SG_OK;
}

/* All declared-setting policies observe the same ordered reachable-owner
 * census and the same exact argv/shape proof. */
static SHELL_NONNULL(1, 2, 3, 4, 5, 6, 7, 8, 9) sg_error_t
    eval_declared_setting(const sg_effect_step_t *step,
                          const env_flow_context_t *ctx,
                          env_prefix_index_t *env,
                          command_subject_index_t *subjects,
                          setting_projection_memo_t *memo, uint32_t *visits,
                          sg_effect_result_t *best, int *rank, bool *decided) {
  operand_storage_t storage;
  const shell_dep_graph_t *graph = ctx->graph;
  const sg_effect_clause_t *clause = &step->rule.first;
  bool layered = layered_setting_rule(&step->rule);
  bool profile_ready = false;
  uint32_t next = 0;
  for (;;) {
    uint32_t owner =
        next_effect_owner(ctx->reachable, graph->node_count, &next, visits);
    if (owner == EFFECT_OWNER_LIMIT)
      return SG_ERR_TRUNC;
    if (owner == EFFECT_OWNER_END)
      return SG_OK;
    const shell_dep_node_t *node = &graph->nodes[owner];
    if (node->type != SHELL_NODE_CMD ||
        node->cmd.kind != SHELL_COMMAND_SIMPLE || !node->cmd.token_count)
      continue;
    sg_error_t error = SG_OK;
    setting_projection_t projection = memoized_declared_setting(
        memo, clause, node, owner, &storage, &error, subjects);
    if (error != SG_OK)
      return error;
    if (projection.subject == FACT_NO)
      continue;
    /* A wrong helper fails the obligation, but its setting grammar does
     * not apply and therefore cannot prove a setting mismatch. */
    if (projection.evidence == SETTING_WRONG_HELPER &&
        step->rule.action == SG_EFFECT_DENY_IF)
      continue;
    fact_truth_t proof = setting_satisfies(projection.evidence);
    if (layered && projection.evidence == SETTING_ABSENT) {
      if (!profile_ready) {
        sg_effect_operand_bytes_t names[ENV_PREFIX_WIDTH];
        const sg_effect_clause_t *profile = &step->rule.second;
        const char *end =
            compiled_env_profile(step, profile->environment_precedence, names);
        setting_test_t expected = explicit_setting_test(clause);
        fact_truth_t fallback = FACT_UNKNOWN;
        if (setting_env_default_kind(profile->kind)) {
          size_t prefix = (size_t)(end + 1u - profile->environment_precedence);
          sg_effect_operand_bytes_t value = {
              end + 1u, profile->environment_precedence_length - prefix};
          fallback = compare_setting_value(value, expected);
        }
        error = prepare_effective_profile(
            step, graph, names, env, expected, visits, fallback,
            setting_env_keeps_empty(profile->kind));
        if (error != SG_OK)
          return error;
        profile_ready = true;
      }
      proof = memoized_effective_profile_test(ctx, env, (uint8_t)owner, visits,
                                              &error);
      if (error != SG_OK)
        return error;
    }
    fact_truth_t violation = requirement_violation(projection.subject, proof);
    consider(best, rank, step, violation, UINT32_MAX, UINT32_MAX, owner,
             UINT32_MAX);
    if (violation == FACT_YES) {
      *decided = true;
      return SG_OK;
    }
  }
}

/* Return the selected literal document, or NULL when an opaque or absent
 * higher-priority setting blocks proof, or the whole profile is empty. */
static SHELL_NONNULL(1) const shell_dep_doc_t *effective_env_prefix(
    env_prefix_index_t *index, uint32_t owner, unsigned role) {
  uint8_t row = index->effective[role][owner];
  if (!row) {
    row = UINT8_MAX;
    for (uint16_t order = index->pipe_orders[role]; order; order >>= 3) {
      unsigned j = (order & 7u) - 1u;
      const shell_dep_doc_t *doc = index->latest[j][owner];
      char decoded[SG_EFFECT_MAX_OPERAND_TEXT];
      size_t length;
      if (!doc || !shell_dep_doc_write_literal_prefix(doc, decoded,
                                                      sizeof(decoded), &length))
        break;
      if (length) {
        row = (uint8_t)(j + 1u);
        break;
      }
    }
    index->effective[role][owner] = row;
  }
  return row == UINT8_MAX ? NULL : index->latest[row - 1u][owner];
}

static int pipe_env_value_order(sg_effect_operand_bytes_t a,
                                sg_effect_operand_bytes_t b) {
  if (a.length != b.length)
    return a.length < b.length ? -1 : 1;
  return memcmp(a.data, b.data, a.length);
}

static SHELL_NONNULL(1, 2) int pipe_env_member_order(const void *a,
                                                     const void *b) {
  const pipe_env_value_t *left = a, *right = b;
  return pipe_env_value_order(left->bytes, right->bytes);
}

static SHELL_NONNULL(1) uint8_t
    pipe_env_class_id(const env_prefix_index_t *index,
                      sg_effect_operand_bytes_t value) {
  uint8_t lo = 0, hi = index->pipe_compatibility_count;
  while (lo < hi) {
    uint8_t mid = (uint8_t)(lo + (hi - lo) / 2u);
    int order = pipe_env_value_order(value, index->pipe_classes[mid].bytes);
    if (!order)
      return index->pipe_classes[mid].class_id;
    if (order < 0)
      hi = mid;
    else
      lo = (uint8_t)(mid + 1u);
  }
  return 0;
}

static SHELL_NONNULL(1, 2) int pipe_env_pair_order(const void *a,
                                                   const void *b) {
  const pipe_env_pair_t *left = a, *right = b;
  int order = pipe_env_value_order(left->left, right->left);
  return order ? order : pipe_env_value_order(left->right, right->right);
}

/* Both table modes share one bounded cold projection; switching either
 * mode or configured bytes invalidates edge comparison memoization. */
static SHELL_NONNULL(1) void prepare_pipe_env_compatibility(
    env_prefix_index_t *index, sg_effect_operand_bytes_t classes,
    sg_effect_operand_bytes_t pairs) {
  bool directed = pairs.length != 0;
  sg_effect_operand_bytes_t spec = directed ? pairs : classes;
  if (directed == index->directed_pipe_compatibility &&
      equal_operand_bytes(index->pipe_compatibility_spec, spec))
    return;
  index->pipe_compatibility_spec = spec;
  index->directed_pipe_compatibility = directed;
  if (directed) {
    index->pipe_compatibility_count =
        pipe_env_pairs(spec, index->pipe_pairs, false);
    qsort(index->pipe_pairs, index->pipe_compatibility_count,
          sizeof(*index->pipe_pairs), pipe_env_pair_order);
  } else {
    index->pipe_compatibility_count =
        spec.length ? pipe_env_classes(spec, index->pipe_classes, false) : 0;
    qsort(index->pipe_classes, index->pipe_compatibility_count,
          sizeof(*index->pipe_classes), pipe_env_member_order);
  }
  index->agreement_ready = false;
}

/* Either document may be NULL when that endpoint has no proven value. */
static SHELL_NONNULL(3) fact_truth_t
    literal_prefix_compatible(const shell_dep_doc_t *a,
                              const shell_dep_doc_t *b,
                              const env_prefix_index_t *index) {
  char left[SG_EFFECT_MAX_OPERAND_TEXT], right[SG_EFFECT_MAX_OPERAND_TEXT];
  size_t na, nb;
  if (!a || !b ||
      !shell_dep_doc_write_literal_prefix(a, left, sizeof(left), &na) ||
      !shell_dep_doc_write_literal_prefix(b, right, sizeof(right), &nb) ||
      !na || !nb)
    return FACT_UNKNOWN;
  if (!index->pipe_compatibility_count)
    return na == nb && !memcmp(left, right, na) ? FACT_YES : FACT_NO;
  pipe_env_pair_t pair = {{left, na}, {right, nb}};
  if (index->directed_pipe_compatibility)
    return bsearch(&pair, index->pipe_pairs, index->pipe_compatibility_count,
                   sizeof(*index->pipe_pairs), pipe_env_pair_order)
               ? FACT_YES
               : FACT_NO;
  uint8_t class_id = pipe_env_class_id(index, pair.left);
  return class_id && class_id == pipe_env_class_id(index, pair.right) ? FACT_YES
                                                                      : FACT_NO;
}

/* Use the same command selection and memoized argv checks for every
 * paired stream property. A known mismatch dominates an unknown endpoint. */
static SHELL_NONNULL(1, 2, 3, 4, 5) fact_truth_t
    pipe_owner_scope(const shell_dep_graph_t *graph, const uint32_t *owner,
                     const st_policy_t *const *policies,
                     command_subject_index_t *subjects, sg_error_t *error) {
  fact_truth_t scope = FACT_YES;
  for (unsigned j = 0; j < 2; ++j) {
    fact_truth_t subject = memoized_command_test(
        subjects, &graph->nodes[owner[j]], policies[j], error);
    if (*error != SG_OK)
      return FACT_UNKNOWN;
    if (subject < scope)
      scope = subject;
    if (scope == FACT_NO)
      break;
  }
  return scope;
}

/* Skipping physically absent candidates must consume the same logical
 * edge budget as inspecting the skipped interval. */
static SHELL_NONNULL(3, 4) bool pipe_visit(uint32_t edge_id,
                                           uint32_t edge_count, uint32_t *next,
                                           uint32_t *visits) {
  uint32_t end = edge_id + (edge_id < edge_count);
  uint32_t charge = end - *next;
  if (charge > SG_EFFECT_MAX_VISITS - *visits)
    return false;
  *visits += charge;
  *next = end;
  return true;
}

/* Observed routes select a producer or consumer and a peer command or
 * stderr sink. No matching retained route means no selected subject. They do
 * not prove launch or byte emission. The producer contract comes only from the
 * declared operand shape. */
static SHELL_NONNULL(1, 2, 4, 5, 6, 7, 8, 9, 10) sg_error_t eval_scoped_origin(
    const sg_effect_step_t *step, const shell_dep_graph_t *graph,
    const shell_flow_command_index_t *reachable, pipe_endpoint_index_t *pipes,
    command_subject_index_t *subjects, argv_property_memo_t *origin,
    uint32_t *visits, sg_effect_result_t *best, int *rank, bool *decided) {
  const sg_effect_clause_t *sink = &step->rule.second;
  bool nonpipe = nonpipe_output_kind(sink->kind);
  bool reverse = receiving_pipe_scope_kind(sink->kind);
  bool auxiliary = auxiliary_pipe_scope_kind(sink->kind);
  unsigned kind = nonpipe     ? nonpipe_output_lane(sink->kind)
                  : auxiliary ? sink->pipe_producer_descriptor == 2u
                              : policy_pipe_output_lane(sink);
  uint32_t next = 0;
  uint16_t cursor = 0;
  if (nonpipe) {
    diagnostic_output_prepare(graph, pipes, kind);
  } else if (auxiliary) {
    cursor = origin_auxiliary_begin(graph, pipes, sink);
  } else {
    pipe_endpoint_prepare(graph, pipes);
  }
  operand_storage_t storage;
  while (next < graph->edge_count) {
    uint32_t id;
    if (nonpipe)
      id = diagnostic_output_next(pipes->nonpipe_outputs[kind], next,
                                  graph->edge_count);
    else if (auxiliary)
      id = shell_dep_pipe_receivers_next(graph, &pipes->auxiliary,
                                         sink->pipe_receiver_descriptor,
                                         kind + 1u, &cursor);
    else
      id = cursor < pipes->streams.count[kind]
               ? shell_dep_pipe_stream_edge(&pipes->streams, kind, cursor++)
               : graph->edge_count;
    if (!pipe_visit(id, graph->edge_count, &next, visits))
      return SG_ERR_TRUNC;
    if (id == graph->edge_count)
      break;
    const shell_dep_edge_t *edge = &graph->edges[id];
    if (reachable &&
        (shell_flow_command_invocation_status(reachable, (uint8_t)edge->from) ==
             SHELL_FLOW_INVOCATION_UNREACHED ||
         (!nonpipe &&
          shell_flow_command_invocation_status(reachable, (uint8_t)edge->to) ==
              SHELL_FLOW_INVOCATION_UNREACHED)))
      continue;
    uint8_t owner = (uint8_t)(reverse ? edge->to : edge->from);
    uint8_t other = (uint8_t)(reverse ? edge->from : edge->to);
    sg_error_t error = SG_OK;
    fact_truth_t peer =
        nonpipe ? ((kind & 1u)
                       ? match_inherited_output_destination(
                             graph->nodes[edge->to].fd.number,
                             sink->inherited_output_destinations)
                       : path_test(graph, &graph->nodes[edge->to].doc, sink))
                : memoized_command_test(subjects, &graph->nodes[other],
                                        sink->peer_policy, &error);
    if (error != SG_OK)
      return error;
    if (peer == FACT_NO)
      continue;
    fact_truth_t violation = memoized_argv_property(
        origin, &step->rule.first, &graph->nodes[owner], owner, &storage,
        &error, subjects, step->rule.action == SG_EFFECT_DENY_IF);
    if (error != SG_OK)
      return error;
    if (peer < violation)
      violation = peer;
    if (violation == FACT_YES &&
        (graph->status & SHELL_DEP_STATUS_UNRESOLVED_ARITHMETIC))
      violation = FACT_UNKNOWN;
    consider(best, rank, step, violation, id, UINT32_MAX, owner,
             nonpipe ? UINT32_MAX : other);
    if (violation == FACT_YES) {
      *decided = true;
      return SG_OK;
    }
  }
  return SG_OK;
}

/* Build one row census for the union of both role profiles, then keep
 * each role's precedence independently. Same names in a different order
 * may reuse the census, never the paired comparison. */
static SHELL_NONNULL(1, 2, 3, 4) sg_error_t
    prepare_pipe_profiles(const sg_effect_step_t *step,
                          const shell_dep_graph_t *graph,
                          env_prefix_index_t *index, uint32_t *visits) {
  sg_effect_operand_bytes_t names[ENV_PREFIX_WIDTH];
  size_t left = step->env_profile_count & 0x0fu, total = left;
  size_t right = step->env_profile_count >> 4;
  compiled_env_profile(step, step->rule.first.environment_precedence, names);
  uint16_t orders[2] = {0, 0};
  for (size_t j = 0; j < left; ++j)
    orders[0] |= (uint16_t)((j + 1u) << (3u * j));
  if (!right)
    orders[1] = orders[0];
  const char *part = step->rule.second.environment_precedence;
  for (size_t j = 0; j < right; ++j) {
    size_t length = step->pipe_profile_lengths[left + j], row = 0;
    sg_effect_operand_bytes_t name = {part, length};
    while (row < total && !equal_operand_bytes(name, names[row]))
      ++row;
    if (row == total)
      names[total++] = name;
    orders[1] |= (uint16_t)((row + 1u) << (3u * j));
    if (j + 1u < right)
      part += length + 1u;
  }
  sg_error_t error = index_env_profile(graph, names, total, index, visits);
  if (error != SG_OK)
    return error;
  for (unsigned role = 0; role < 2; ++role) {
    if (index->pipe_orders[role] == orders[role])
      continue;
    memset(index->effective[role], 0, graph->node_count);
    index->pipe_orders[role] = orders[role];
    index->agreement_ready = false;
  }
  return SG_OK;
}

/* Positive pipe edges already encode the descriptor endpoints. Cache
 * each endpoint test by owner and role; redirects can create fan-out. */
static SHELL_NONNULL(1, 2, 3, 4, 5, 6, 7, 8, 9) sg_error_t
    eval_pipe_env(const sg_effect_step_t *step, const shell_dep_graph_t *graph,
                  env_prefix_index_t *index, pipe_endpoint_index_t *pipes,
                  command_subject_index_t *subjects, uint32_t *visits,
                  sg_effect_result_t *best, int *rank, bool *decided) {
  bool precedence = pipe_env_precedence_rule(&step->rule);
  bool agreement = !pipe_env_literal_action(step->rule.action);
  bool proof_only =
      step->rule.action == SG_EFFECT_DENY_IF_PIPE_ENV_LITERAL_MISMATCH ||
      step->rule.action == SG_EFFECT_DENY_IF_PIPE_ENV_INCOMPATIBLE;
  const char *name = step->rule.first.environment_name;
  size_t name_length = precedence ? 0 : step->env_name_length;
  sg_effect_operand_bytes_t literals[2];
  uint8_t rows[2] = {0, 0}, cache_role[2] = {0, 0};
  sg_error_t error;
  if (precedence) {
    error = prepare_pipe_profiles(step, graph, index, visits);
  } else {
    size_t second_length = step->env_profile_lengths[1];
    sg_effect_operand_bytes_t names[2] = {
        {name, name_length},
        {step->rule.second.environment_name, second_length},
    };
    rows[1] = !equal_operand_bytes(names[0], names[1]);
    size_t count = 1u + rows[1];
    if (!agreement) {
      literals[0] = (sg_effect_operand_bytes_t){
          name + name_length + 1u,
          step->rule.first.environment_assignment_length - name_length - 1u};
      literals[1] = (sg_effect_operand_bytes_t){
          names[1].data + second_length + 1u,
          step->rule.second.environment_assignment_length - second_length - 1u};
      cache_role[1] = rows[1] || !equal_operand_bytes(literals[0], literals[1]);
    }
    error = index_env_profile(graph, names, count, index, visits);
    if (error == SG_OK && (index->pipe_orders[0] || index->pipe_orders[1])) {
      index->pipe_orders[0] = index->pipe_orders[1] = 0;
      index->agreement_ready = false;
    }
  }
  if (error != SG_OK)
    return error;
  prepare_pipe_env_compatibility(index, step->rule.pipe_environment_classes,
                                 step->rule.pipe_environment_pairs);

  uint8_t literal[2][SHELL_DEP_MAX_NODES];
  if (!agreement) {
    memset(literal[0], EFFECT_SUBJECT_UNTESTED, graph->node_count);
    if (cache_role[1])
      memset(literal[1], EFFECT_SUBJECT_UNTESTED, graph->node_count);
  }
  const st_policy_t *policies[2] = {step->rule.first.owner_policy,
                                    step->rule.second.owner_policy};
  pipe_endpoint_prepare(graph, pipes);
  unsigned lane = step->rule.first.pipe_producer_descriptor == 2;
  uint32_t next = 0;
  uint16_t cursor = 0;
  while (next < graph->edge_count) {
    uint32_t i =
        cursor < pipes->streams.count[lane]
            ? shell_dep_pipe_stream_edge(&pipes->streams, lane, cursor++)
            : graph->edge_count;
    if (!pipe_visit(i, graph->edge_count, &next, visits))
      return SG_ERR_TRUNC;
    if (i == graph->edge_count)
      break;
    const shell_dep_edge_t *edge = &graph->edges[i];
    uint32_t owner[2] = {edge->from, edge->to};
    fact_truth_t scope =
        pipe_owner_scope(graph, owner, policies, subjects, &error);
    if (error != SG_OK)
      return error;
    if (scope == FACT_NO)
      continue;
    fact_truth_t proof = FACT_YES;
    if (agreement) {
      if (!index->agreement_ready) {
        memset(index->agreement, 0,
               graph->edge_count * sizeof(*index->agreement));
        index->agreement_ready = true;
      }
      uint8_t memo = index->agreement[i];
      if (!memo) {
        const shell_dep_doc_t *left =
            precedence ? effective_env_prefix(index, owner[0], 0)
                       : index->latest[0][owner[0]];
        const shell_dep_doc_t *right =
            precedence ? effective_env_prefix(index, owner[1], 1)
                       : index->latest[rows[1]][owner[1]];
        memo = (uint8_t)(literal_prefix_compatible(left, right, index) + 1u);
        index->agreement[i] = memo;
      }
      proof = (fact_truth_t)(memo - 1u);
    } else {
      for (unsigned j = 0; j < 2; ++j) {
        uint8_t *memo = &literal[cache_role[j]][owner[j]];
        if (*memo == EFFECT_SUBJECT_UNTESTED)
          *memo = (uint8_t)literal_prefix_test(index->latest[rows[j]][owner[j]],
                                               literals[j].data,
                                               literals[j].length);
        if (*memo < proof)
          proof = (fact_truth_t)*memo;
      }
    }
    if (proof == FACT_YES ||
        (proof_only && (scope != FACT_YES || proof != FACT_NO)))
      continue;
    fact_truth_t violation =
        scope == FACT_YES && proof == FACT_NO ? FACT_YES : FACT_UNKNOWN;
    consider(best, rank, step, violation, i, UINT32_MAX, owner[0], owner[1]);
    if (violation == FACT_YES) {
      *decided = true;
      return SG_OK;
    }
  }
  return SG_OK;
}

/* A positive stderr route is enough to violate isolation in the graph:
 * the policy does not need to prove simultaneous byte emission. */
static SHELL_NONNULL(1, 2, 3, 4, 5, 6, 7, 8) sg_error_t
    eval_pipe_stdout_only(const sg_effect_step_t *step,
                          const shell_dep_graph_t *graph,
                          pipe_endpoint_index_t *pipes,
                          command_subject_index_t *subjects, uint32_t *visits,
                          sg_effect_result_t *best, int *rank, bool *decided) {
  pipe_endpoint_prepare(graph, pipes);
  const shell_dep_pipe_streams_t *streams = &pipes->streams;
  bool uncertain = graph->status & SHELL_DEP_STATUS_UNRESOLVED_ARITHMETIC;
  if (!uncertain && !streams->count[1]) {
    uint32_t next = 0;
    return pipe_visit(graph->edge_count, graph->edge_count, &next, visits)
               ? SG_OK
               : SG_ERR_TRUNC;
  }
  if (!pipes->mates_ready) {
    shell_dep_pipe_stream_mates(graph, streams, pipes->mate);
    pipes->mates_ready = true;
  }
  const st_policy_t *policies[2] = {step->rule.first.owner_policy,
                                    step->rule.first.peer_policy};
  /* Normally only stderr can violate the requirement. With incomplete
   * arithmetic coverage retain stdout pairs as unknown candidates too. */
  uint16_t cursor[2] = {uncertain ? 0 : streams->count[0], 0};
  uint32_t next = 0;
  while (next < graph->edge_count) {
    uint32_t out = cursor[0] < streams->count[0]
                       ? shell_dep_pipe_stream_edge(streams, 0, cursor[0])
                       : graph->edge_count;
    uint32_t err = cursor[1] < streams->count[1]
                       ? shell_dep_pipe_stream_edge(streams, 1, cursor[1])
                       : graph->edge_count;
    unsigned stream = out > err;
    uint32_t id = stream ? err : out;
    if (!pipe_visit(id, graph->edge_count, &next, visits))
      return SG_ERR_TRUNC;
    if (id == graph->edge_count)
      break;
    ++cursor[stream];
    uint16_t other = pipes->mate[id];
    if (uncertain && other && other - 1u < id)
      continue; /* Already considered that directed pair. */

    const shell_dep_edge_t *edge = &graph->edges[id];
    uint32_t owner[2] = {edge->from, edge->to};
    sg_error_t error = SG_OK;
    fact_truth_t scope =
        pipe_owner_scope(graph, owner, policies, subjects, &error);
    if (error != SG_OK)
      return error;
    if (scope == FACT_NO)
      continue;
    uint32_t first = stream && other ? other - 1u : id;
    uint32_t second = other ? (stream ? id : other - 1u) : UINT32_MAX;
    fact_truth_t violation =
        scope == FACT_YES && !uncertain ? FACT_YES : FACT_UNKNOWN;
    consider(best, rank, step, violation, first, second, owner[0], owner[1]);
    if (violation == FACT_YES) {
      *decided = true;
      return SG_OK;
    }
  }
  return SG_OK;
}

/* A selected pair obtains both paths from the same exact invocation.
 * Substitute its directory lane before normalizing either relative path. */
static SHELL_NONNULL(1, 2, 3, 4) fact_truth_t
    file_operand_relation_lane(const shell_dep_graph_t *graph,
                               const sg_effect_rule_t *rule,
                               const shell_dep_doc_t *first,
                               const shell_dep_doc_t *second, uint32_t cwd) {
  shell_dep_doc_t left = *first, right = *second;
  if (cwd != UINT32_MAX) {
    left.cwd_offset = right.cwd_offset = cwd;
    left.cwd_known = right.cwd_known = true;
    left.cwd_absolute = right.cwd_absolute = true;
  }
  effect_file_key_t a, b;
  a.length = b.length = FILE_KEY_UNREAD;
  resolve_file_key(graph, &left, &a);
  resolve_file_key(graph, &right, &b);
  if (a.length == FILE_KEY_UNKNOWN || b.length == FILE_KEY_UNKNOWN ||
      a.has_parent_component || b.has_parent_component)
    return FACT_UNKNOWN;
  if (rule->action == SG_EFFECT_REQUIRE_MATCHING_RELATIVE_FILE_OPERANDS) {
    sg_effect_operand_bytes_t from = file_operand_subpath(
        (document_key_view_t){a.bytes, a.length, false}, &rule->first);
    sg_effect_operand_bytes_t to = file_operand_subpath(
        (document_key_view_t){b.bytes, b.length, false}, &rule->second);
    return from.length && equal_operand_bytes(from, to) ? FACT_YES : FACT_NO;
  }
  if (operand_root_relation(rule->action))
    return a.length > b.length &&
                   path_in_lexical_tree(a.bytes, a.length, b.bytes, b.length) &&
                   relative_target_depth_allowed(a.bytes, a.length, b.length,
                                                 rule->maximum_operand_depth)
               ? FACT_YES
               : FACT_NO;
  if (equal_operand_bytes((sg_effect_operand_bytes_t){a.bytes, a.length},
                          (sg_effect_operand_bytes_t){b.bytes, b.length}))
    return FACT_NO;
  if (rule->action != SG_EFFECT_REQUIRE_SIBLING_FILE_OPERANDS)
    return FACT_YES;
  size_t parent = lexical_parent_span(a.bytes, a.length);
  return parent && parent == lexical_parent_span(b.bytes, b.length) &&
                 !memcmp(a.bytes, b.bytes, parent)
             ? FACT_YES
             : FACT_NO;
}

/* A positive requirement must not confuse an unknown field with a
 * proved different one. Both models have one command subject, but their
 * independently declared shapes still have to supply the two fields. */
static SHELL_NONNULL(1, 2, 3, 5, 6) fact_truth_t
    file_operand_relation_violation(const shell_dep_graph_t *graph,
                                    const sg_effect_rule_t *rule,
                                    const effect_fact_t *first,
                                    const effect_fact_t *second,
                                    command_subject_index_t *subjects,
                                    sg_error_t *error) {
  fact_truth_t proof = FACT_UNKNOWN;
  if (first->certainty == FACT_YES && second && second->certainty == FACT_YES) {
    if (first->operand_slot == second->operand_slot) {
      /* A failed role declaration is not a witnessed target escape. */
      proof = rule->action == SG_EFFECT_DENY_IF_FILE_OPERAND_NOT_BELOW_ROOT
                  ? FACT_UNKNOWN
                  : FACT_NO;
    } else {
      const shell_dep_cmd_t *cmd = &graph->nodes[first->owner].cmd;
      uint16_t alternate = cmd->cwd_alternate;
      proof = file_operand_relation_lane(
          graph, rule, first->document, second->document,
          alternate ? cmd->cwd_offset : UINT32_MAX);
      if (alternate && proof != FACT_UNKNOWN &&
          file_operand_relation_lane(graph, rule, first->document,
                                     second->document, alternate - 1u) != proof)
        proof = FACT_UNKNOWN;
    }
  }
  if (proof == FACT_YES)
    return FACT_NO;
  fact_truth_t subject = modeled_operand_subject(
      &graph->nodes[first->owner], &rule->first, first->shape, error, subjects);
  return requirement_violation(subject, proof);
}

static SHELL_NONNULL(1) bool strip_command_key_suffix(
    sg_effect_operand_bytes_t *key, sg_effect_operand_bytes_t suffix) {
  if (!suffix.length)
    return true;
  if (key->length <= suffix.length ||
      memcmp(key->data + key->length - suffix.length, suffix.data,
             suffix.length))
    return false;
  key->length -= suffix.length;
  return true;
}

static SHELL_NONNULL(1, 2, 4) bool project_command_key_bytes(
    const sg_effect_operand_model_t *model, const char *word, size_t length,
    sg_effect_operand_bytes_t *key) {
  operand_selection_t selected = {.length = length};
  if (!modeled_operand_bytes(model, word, &selected, &key->length))
    return false;
  key->data = word + model->operand_prefix.length;
  return strip_command_key_suffix(key, model->key_suffix);
}

/* Locate marked data in the exact admitted argv. Extraction prefixes are
 * not option declarations. Keep the two interpretations separate. This
 * produces the same shape and logical slot as fixed-operand projection. */
static SHELL_NONNULL(1, 2, 3, 4, 5, 6) bool read_marked_operand(
    const shell_dep_node_t *node, const sg_effect_operand_model_t *model,
    operand_storage_t *storage, command_subject_index_t *subjects,
    operand_selection_t *selection, sg_error_t *error, bool source_only) {
  *selection = (operand_selection_t){.length = SIZE_MAX};
  unsigned char argv[EFFECT_ARGV_CAPACITY];
  effect_argv_cursor_t cursor = {0};
  effect_argv_scope_t scope =
      frame_modeled_argv(node, model, storage, subjects, argv, &cursor);
  if (scope != EFFECT_ARGV_EXACT)
    return scope != EFFECT_ARGV_OUTSIDE;
  fact_truth_t shape = framed_command_test(node, model->shape_policy, argv,
                                           cursor.used, subjects, error);
  if (shape == FACT_NO)
    selection->shape = SHAPE_EXCLUDED;
  if (shape != FACT_YES)
    return true;
  selection->shape = SHAPE_MATCHED;
  sg_effect_operand_model_t layout = *model;
  layout.setting_option = (sg_effect_operand_bytes_t){0};
  layout.setting_short_alias = (sg_effect_operand_bytes_t){0};
  shell_netstring_view_t field;
  size_t index;
  if (option_window_tail(&layout, argv, &cursor, &field,
                         model->data_window_marker, &index) != FACT_YES)
    return true;
  if (advance_data_window_field(argv + cursor.used, model->data_window_offset,
                                &field) != FACT_YES)
    return true;
  index += model->data_window_offset;
  if (source_only) {
    layout.argument = (uint32_t)index;
    select_certified_operand(node, &layout, subjects->arguments, storage->data,
                             sizeof(storage->data), selection,
                             (sg_effect_operand_bytes_t){0}, true,
                             cursor.fields);
    return true;
  }
  if (field.payload_length > sizeof(storage->data) ||
      memchr(field.payload, 0, field.payload_length))
    return true;
  memcpy(storage->data, field.payload, field.payload_length);
  selection->length = field.payload_length;
  selection->slot = (uint32_t)index;
  return true;
}

/* A selected attempt without a proved key cannot discharge a retry
 * requirement. Keep outside-scope commands separate from unproved keys.
 * On a proved key, the optional slot identifies its actual logical field. */
static SHELL_NONNULL(1, 2, 3, 4, 5, 6) fact_truth_t
    selected_command_key(const shell_dep_node_t *node,
                         const sg_effect_clause_t *selector,
                         operand_storage_t *storage,
                         sg_effect_operand_bytes_t *key, sg_error_t *error,
                         command_subject_index_t *subjects, uint32_t *slot) {
  if (node->type != SHELL_NODE_CMD || node->cmd.kind != SHELL_COMMAND_SIMPLE ||
      !node->cmd.token_count)
    return FACT_NO;
  const sg_effect_operand_model_t *model = selector->operand_model;
  operand_selection_t selection;
  bool candidate = model->data_window_marker.length
                       ? read_marked_operand(node, model, storage, subjects,
                                             &selection, error, false)
                       : read_modeled_operand(node, model, storage->data,
                                              sizeof(storage->data), &selection,
                                              (sg_effect_operand_bytes_t){0},
                                              error, subjects, false);
  if (!candidate)
    return FACT_NO;
  if (*error != SG_OK || !direct_operand_owner(&node->cmd))
    return FACT_UNKNOWN;
  fact_truth_t subject =
      modeled_operand_subject(node, selector, selection.shape, error, subjects);
  if (subject != FACT_YES)
    return subject;
  if (!project_command_key_bytes(model, storage->data, selection.length, key))
    return FACT_UNKNOWN;
  if (slot)
    *slot = selection.slot;
  return FACT_YES;
}

/* Renormalize both relative paths against the same directory lane; a
 * possible equality in only one lane does not prove agreement. */
static SHELL_NONNULL(1) fact_truth_t
    key_path_lane_violation(const shell_dep_graph_t *graph,
                            sg_effect_operand_bytes_t a,
                            sg_effect_operand_bytes_t b, bool relative,
                            uint32_t cwd, bool absolute) {
  sg_effect_operand_bytes_t paths[] = {a, b};
  effect_file_key_t keys[2];
  for (unsigned j = 0; j < 2; ++j) {
    sg_effect_operand_bytes_t path = paths[j];
    if (!relative || path.data[0] == '/') {
      if (!absolute_lexical_operand_key(graph, path, &keys[j]))
        return FACT_UNKNOWN;
    } else if (!absolute || !lexical_operand_key_at(graph, path, cwd, &keys[j]))
      return FACT_UNKNOWN;
  }
  return keys[0].length == keys[1].length &&
                 !memcmp(keys[0].bytes, keys[1].bytes, keys[0].length)
             ? FACT_NO
             : FACT_YES;
}

/* Both keys require independent declared argv membership. The extra CWD
 * contract does not try to discover a helper's directory at runtime. */
static SHELL_NONNULL(1, 2, 3) fact_truth_t
    key_value_violation(const shell_dep_graph_t *graph,
                        const sg_effect_rule_t *rule,
                        const shell_dep_cmd_t *cmd, sg_effect_operand_bytes_t a,
                        sg_effect_operand_bytes_t b) {
  if (!rule->command_keys_are_absolute_paths)
    return equal_operand_bytes(a, b) ? FACT_NO : FACT_YES;
  bool relative = rule->command_keys_at_invocation_cwd;
  uint16_t alternate = relative && (a.data[0] != '/' || b.data[0] != '/')
                           ? cmd->cwd_alternate
                           : 0u;
  fact_truth_t first = key_path_lane_violation(
      graph, a, b, relative, cmd->cwd_offset,
      (cmd->cwd_known && cmd->cwd_absolute) || alternate);
  if (!alternate || first == FACT_UNKNOWN)
    return first;
  return key_path_lane_violation(graph, a, b, relative, alternate - 1u, true) ==
                 first
             ? first
             : FACT_UNKNOWN;
}

/* Select the key field only within the independently admitted helper frame.
 * FACT_NO denotes an excluded helper role. The field and head borrow argv. */
static SHELL_NONNULL(1, 2, 3, 4, 5, 6) fact_truth_t framed_helper_key_field(
    const sg_effect_clause_t *helper, const unsigned char *argv,
    const effect_argv_cursor_t *cursor, shell_netstring_view_t *head,
    shell_netstring_view_t *requested, sg_error_t *error) {
  const sg_effect_operand_model_t *helper_model = helper->operand_model;
  fact_truth_t located =
      helper->argument_marker_length
          ? option_window_tail(
                helper_model, argv, cursor, head,
                (sg_effect_operand_bytes_t){helper->argument_marker,
                                            helper->argument_marker_length},
                NULL)
      : framed_modeled_tail(helper_model, argv, cursor, head, NULL)
          ? FACT_YES
          : FACT_UNKNOWN;
  if (located != FACT_YES)
    return located;
  if (!head->payload_length)
    return FACT_NO;
  size_t tail = cursor->used - (size_t)(head->record - argv);
  fact_truth_t allowed =
      match_effect_argv(helper->peer_policy, head->record, tail, error);
  if (allowed != FACT_YES)
    return allowed;

  return locate_helper_field(helper_model, head, tail,
                             helper->helper_key_argument, requested, NULL,
                             false);
}

static SHELL_NONNULL(1, 2, 3) bool project_helper_key_bytes(
    const sg_effect_operand_model_t *helper_model,
    const shell_netstring_view_t *requested,
    sg_effect_operand_bytes_t *target) {
  const sg_effect_operand_bytes_t prefix = helper_model->helper_key_prefix;
  if (requested->payload_length <= prefix.length ||
      (prefix.length && !operand_prefix((const char *)requested->payload,
                                        requested->payload_length, prefix)))
    return false;
  *target = (sg_effect_operand_bytes_t){
      (const char *)requested->payload + prefix.length,
      requested->payload_length - prefix.length,
  };
  return strip_command_key_suffix(target, helper_model->helper_key_suffix);
}

/* A helper-level key is measured inside the approved helper slice.
 * Observe the outer subject, its two declared grammars and the exact helper
 * suffix from one immutable argv frame. A wrapper flag cannot impersonate
 * a field of the admitted helper, even if its key bytes match. */
static SHELL_NONNULL(1, 2, 3, 4, 5, 6) fact_truth_t
    helper_key_relation_violation(const shell_dep_graph_t *graph,
                                  const shell_dep_node_t *node,
                                  const sg_effect_rule_t *rule,
                                  operand_storage_t *storage, sg_error_t *error,
                                  command_subject_index_t *subjects) {
  const sg_effect_clause_t *helper = &rule->second;
  fact_truth_t invalid_role =
      rule->action == SG_EFFECT_DENY_IF_COMMAND_KEYS_DIFFER ? FACT_UNKNOWN
                                                            : FACT_YES;
  const sg_effect_operand_model_t *lock_model = rule->first.operand_model;
  const sg_effect_operand_model_t *helper_model = helper->operand_model;
  unsigned char argv[EFFECT_ARGV_CAPACITY];
  effect_argv_cursor_t cursor = {0};
  effect_argv_scope_t scope =
      frame_modeled_argv(node, lock_model, storage, subjects, argv, &cursor);
  if (scope != EFFECT_ARGV_EXACT)
    return scope == EFFECT_ARGV_OUTSIDE ? FACT_NO : FACT_UNKNOWN;
  fact_truth_t subject = framed_command_test(node, helper->owner_policy, argv,
                                             cursor.used, subjects, error);
  if (subject != FACT_YES || *error != SG_OK)
    return subject;
  if (framed_command_test(node, lock_model->shape_policy, argv, cursor.used,
                          subjects, error) != FACT_YES ||
      framed_command_test(node, helper_model->shape_policy, argv, cursor.used,
                          subjects, error) != FACT_YES)
    return FACT_UNKNOWN;
  shell_netstring_view_t head, lock, requested;
  sg_effect_operand_bytes_t target, lock_key;
  fact_truth_t projected =
      framed_helper_key_field(helper, argv, &cursor, &head, &requested, error);
  if (projected != FACT_YES)
    return projected == FACT_NO ? invalid_role : FACT_UNKNOWN;
  if (rule->first.kind == SG_EFFECT_COMMAND_HELPER_KEY) {
    shell_netstring_view_t left_head;
    projected = framed_helper_key_field(&rule->first, argv, &cursor, &left_head,
                                        &lock, error);
    if (projected != FACT_YES)
      return projected == FACT_NO ? invalid_role : FACT_UNKNOWN;
    if (left_head.record != head.record || lock.record == requested.record)
      return invalid_role;
    if (!project_helper_key_bytes(lock_model, &lock, &lock_key))
      return FACT_UNKNOWN;
  } else {
    size_t left = operand_slot_for_width(lock_model, cursor.fields);
    if (!left || !framed_operand_view((const char *)argv, cursor.used, left,
                                      &lock, NULL))
      return FACT_UNKNOWN;
    if (lock.record >= head.record)
      return invalid_role;
    if (!project_command_key_bytes(lock_model, (const char *)lock.payload,
                                   lock.payload_length, &lock_key))
      return FACT_UNKNOWN;
  }
  if (!project_helper_key_bytes(helper_model, &requested, &target))
    return FACT_UNKNOWN;
  return key_value_violation(graph, rule, &node->cmd, lock_key, target);
}

/* The roles share one declared command subject. Compare the projected
 * keys after independent selection; the two declarations must select
 * different logical fields even when their source spellings differ. */
static SHELL_NONNULL(1, 2, 3, 4, 5, 6, 7) fact_truth_t
    key_operand_relation_violation(const shell_dep_graph_t *graph,
                                   const shell_dep_node_t *node,
                                   const sg_effect_rule_t *rule,
                                   operand_storage_t *first,
                                   operand_storage_t *second, sg_error_t *error,
                                   command_subject_index_t *subjects) {
  if (rule->second.kind == SG_EFFECT_COMMAND_HELPER_KEY)
    return helper_key_relation_violation(graph, node, rule, first, error,
                                         subjects);
  sg_effect_operand_bytes_t a, b;
  uint32_t left, right;
  fact_truth_t selected = selected_command_key(node, &rule->first, first, &a,
                                               error, subjects, &left);
  if (selected != FACT_YES)
    return selected;
  if (selected_command_key(node, &rule->second, second, &b, error, subjects,
                           &right) != FACT_YES)
    return FACT_UNKNOWN;
  if (left == right)
    return rule->action == SG_EFFECT_DENY_IF_COMMAND_KEYS_DIFFER ? FACT_UNKNOWN
                                                                 : FACT_YES;
  return key_value_violation(graph, rule, &node->cmd, a, b);
}

/* The second role is an observed surviving file on the same invocation.
 * A descriptor copy may borrow an older open's identity, so compare the
 * retained document, not the command's current CWD or the last redirection. */
static SHELL_NONNULL(1, 2, 4, 5, 6) fact_truth_t
    relative_binding_violation(const shell_dep_graph_t *graph,
                               const sg_effect_rule_t *rule, uint8_t owner,
                               operand_storage_t *storage,
                               command_subject_index_t *subjects,
                               sg_error_t *error) {
  effect_file_key_t scratch;
  file_projection_t projected =
      memo_file_projection(graph, rule->first.operand_model, owner, storage,
                           &scratch, error, subjects, NULL);
  if (projected.outside)
    return FACT_NO;
  const shell_dep_node_t *node = &graph->nodes[owner];
  const shell_dep_cmd_t *cmd = &node->cmd;
  uint16_t docs;
  if (launch_input_binding_kind(rule->second.kind))
    docs = launch_binding_documents(common_launch_input_document(cmd),
                                    whole_launch_stdin_pair(cmd));
  else {
    unsigned lane = rule->second.output_descriptor - 1u;
    docs = launch_binding_documents(cmd->launch_output_files[lane],
                                    whole_launch_output_pair(cmd, lane));
  }
  fact_truth_t proof = launch_file_matches_operand(
      graph, cmd, docs, &projected, subjects->document_keys, &rule->first,
      &rule->second, false);
  if (proof == FACT_YES)
    return FACT_NO;
  if (*error != SG_OK || !direct_operand_owner(cmd))
    return FACT_UNKNOWN;
  fact_truth_t subject = modeled_operand_subject(
      node, &rule->first, projected.shape, error, subjects);
  return requirement_violation(subject, proof);
}

/* Both operand projections are owned by the current invocation. Check
 * the actual decoded slots, not the declaration's direction or address. */
static SHELL_NONNULL(1, 2, 4, 5, 6, 7, 8) sg_error_t
    eval_operand_pair(const sg_effect_step_t *step,
                      const shell_dep_graph_t *graph,
                      const shell_flow_command_index_t *reachable,
                      uint32_t *visits, sg_effect_result_t *best, int *rank,
                      bool *decided, command_subject_index_t *subjects) {
  operand_storage_t first, second;
  sg_error_t error = SG_OK;
  bool require = operand_pair_requirement(step->rule.action);
  bool proof_only =
      step->rule.action == SG_EFFECT_DENY_IF_FILE_OPERAND_NOT_BELOW_ROOT ||
      step->rule.action == SG_EFFECT_DENY_IF_COMMAND_KEYS_DIFFER;
  bool relative_binding =
      step->rule.action == SG_EFFECT_REQUIRE_MATCHING_RELATIVE_FILE_OPERANDS &&
      route_binding_kind(step->rule.second.kind);
  bool keys = key_operand_relation(step->rule.action);
  uint32_t next = 0;
  for (;;) {
    uint32_t owner =
        next_effect_owner(reachable, graph->node_count, &next, visits);
    if (owner == EFFECT_OWNER_LIMIT)
      return SG_ERR_TRUNC;
    if (owner == EFFECT_OWNER_END)
      return SG_OK;
    fact_truth_t violation;
    if (step->rule.first.kind == SG_EFFECT_COMMAND_FILE_TAIL) {
      const shell_dep_node_t *node = &graph->nodes[owner];
      if (node->type != SHELL_NODE_CMD ||
          node->cmd.kind != SHELL_COMMAND_SIMPLE || !node->cmd.token_count)
        continue;
      violation = framed_argv_requirement(node, &step->rule.first, &first,
                                          &error, subjects, false,
                                          step->rule.maximum_operand_depth);
    } else if (relative_binding) {
      violation = relative_binding_violation(graph, &step->rule, (uint8_t)owner,
                                             &first, subjects, &error);
    } else if (keys) {
      violation = key_operand_relation_violation(graph, &graph->nodes[owner],
                                                 &step->rule, &first, &second,
                                                 &error, subjects);
    } else {
      effect_fact_t a, b;
      bool projected = project_clause(graph, owner, &step->rule.first, &a,
                                      &first, &error, subjects);
      if (error != SG_OK)
        return error;
      if (!projected || (!require && a.certainty != FACT_YES))
        continue;
      projected = project_clause(graph, owner, &step->rule.second, &b, &second,
                                 &error, subjects);
      if (error != SG_OK)
        return error;
      if (require) {
        violation = file_operand_relation_violation(
            graph, &step->rule, &a, projected ? &b : NULL, subjects, &error);
      } else {
        effect_file_key_t ka, kb;
        ka.length = kb.length = FILE_KEY_UNREAD;
        if (!projected || b.certainty != FACT_YES ||
            a.operand_slot == b.operand_slot ||
            join_test(graph, step->rule.join, &a, &b, &ka, &kb) != FACT_YES)
          continue;
        violation =
            clause_test(graph, &step->rule.first, &a, &ka, &error, subjects);
        if (violation == FACT_YES)
          violation =
              clause_test(graph, &step->rule.second, &b, &kb, &error, subjects);
        if (violation != FACT_YES)
          violation = FACT_NO;
      }
    }
    if (error != SG_OK)
      return error;
    if (require && !reachable && violation == FACT_YES)
      violation = FACT_UNKNOWN;
    if (proof_only && violation == FACT_UNKNOWN)
      continue;
    consider(best, rank, step, violation, UINT32_MAX, UINT32_MAX, owner, owner);
    if (violation == FACT_YES) {
      *decided = true;
      return SG_OK;
    }
  }
}

enum { PRIOR_RAW_SUCCESS = 1u, PRIOR_RAW_FAILURE = 2u };

static uint8_t prior_return_mask(sg_effect_action_t action) {
  switch (action) {
  case SG_EFFECT_REQUIRE_PRIOR_FAILURE:
    return PRIOR_RAW_FAILURE;
  case SG_EFFECT_REQUIRE_PRIOR_RETURN:
    return PRIOR_RAW_SUCCESS | PRIOR_RAW_FAILURE;
  default:
    return PRIOR_RAW_SUCCESS;
  }
}

/* A cut walk depends on the verifier and raw phase, not the target. Preserve
 * its ordered phase prefix and suspended cursor for another target.
 * Relative visit offsets preserve the logical work-limit boundary. */
typedef struct {
  const st_policy_t *verifier; /* NULL until initialized. */
  shell_flow_cursor_t cursor;
  /* Shellsplit emits at most one setup and one invocation per owner. */
  uint16_t at[2u * SHELL_DEP_MAX_NODES];
  uint16_t point[2u * SHELL_DEP_MAX_NODES];
  uint16_t count, total;
  bool complete;
  uint8_t return_mask;
} prior_success_trace_t;

/* A repeated pair has the same first witness (or none) and logical visit
 * cost. Its verdict and rule identity still belong to the current step. */
typedef struct {
  const sg_effect_clause_t *target; /* NULL until populated. */
  const sg_effect_clause_t *verifier;
  uint16_t spent;
  uint16_t edge; /* UINT16_MAX if there is no edge witness. */
  uint8_t owner; /* SHELL_FLOW_NO_OWNER when there is no owner witness. */
  uint8_t return_mask;
} prior_success_result_t;

enum { PRIOR_RESULT_SLOTS = 4 };
typedef struct {
  prior_success_result_t entry[PRIOR_RESULT_SLOTS];
  uint8_t next;
} prior_success_results_t;

/* Scope-pair proofs are independent of rule rank and ID. A short exact
 * scan avoids imposing an ordering on unrelated policy pointers. */
static SHELL_NONNULL(1,
                     2) bool same_phase_selector(const sg_effect_clause_t *a,
                                                 const sg_effect_clause_t *b) {
  return a->kind == b->kind && a->owner_policy == b->owner_policy &&
         (!setup_path_selector_kind(a->kind) ||
          (a->path_open_modes == b->path_open_modes &&
           open_scope_uses_cwd(a) == open_scope_uses_cwd(b))) &&
         ((a->kind != SG_EFFECT_AUX_FD_FILE_SLOT &&
           !auxiliary_route_binding_kind(a->kind)) ||
          (a->auxiliary_descriptor == b->auxiliary_descriptor &&
           a->auxiliary_open_modes == b->auxiliary_open_modes &&
           a->scope_path_at_command_cwd == b->scope_path_at_command_cwd)) &&
         scope_path_match(a) == scope_path_match(b) &&
         a->path_length == b->path_length &&
         (!a->path_length || !memcmp(a->path, b->path, a->path_length));
}

/* Distinct helper guards of the same wrapper need distinct route proofs. */
static SHELL_NONNULL(1, 2, 3) prior_success_result_t *prior_result_for(
    prior_success_results_t *results, const sg_effect_clause_t *target,
    const sg_effect_clause_t *verifier, uint8_t return_mask) {
  for (uint8_t i = 0; i < PRIOR_RESULT_SLOTS; ++i)
    if (results->entry[i].target &&
        same_pipeline_selector(results->entry[i].verifier, verifier) &&
        results->entry[i].return_mask == return_mask &&
        same_phase_selector(results->entry[i].target, target))
      return &results->entry[i];
  unsigned slot = results->next;
  results->next = (uint8_t)((slot + 1u) % PRIOR_RESULT_SLOTS);
  results->entry[slot].target = NULL;
  return &results->entry[slot];
}

_Static_assert(SHELL_FLOW_MAX_POINTS <= UINT16_MAX, "trace visit offset");
_Static_assert(SHELL_DEP_MAX_NODES <= UINT8_MAX, "trace owner index");

typedef struct {
  const sg_effect_step_t *step;
  const shell_dep_graph_t *graph;
  uint32_t *visits;
  sg_error_t error;
  command_subject_index_t *subjects;
  uint32_t visit_base;
  /* Optional map for a setup-target query: first applicable edge by owner. */
  const uint16_t *open_edges;
  uint8_t witness;
  uint16_t edge;
} prior_success_query_t;

_Static_assert(SHELL_DEP_MAX_EDGES + SHELL_FLOW_MAX_POINTS <= UINT16_MAX,
               "prior-success memo visit cost");

static SHELL_NONNULL(1) bool prior_success_target(prior_success_query_t *q,
                                                  uint8_t owner) {
  fact_truth_t target =
      memoized_command_test(q->subjects, &q->graph->nodes[owner],
                            q->step->rule.first.owner_policy, &q->error);
  if (q->error != SG_OK || target == FACT_NO)
    return false;
  q->witness = owner;
  return true;
}

static SHELL_NONNULL(1,
                     2) bool prior_success_at(prior_success_query_t *q,
                                              const shell_flow_point_t *point) {
  if (!q->open_edges)
    return point->kind == SHELL_FLOW_INVOKE &&
           prior_success_target(q, point->owner);
  if (point->kind != SHELL_FLOW_FILE_SETUP ||
      q->open_edges[point->owner] == UINT16_MAX)
    return false;
  q->witness = point->owner;
  q->edge = q->open_edges[point->owner];
  return true;
}

/* Charge the original logical prefix even when its physical walk can be
 * skipped. The limit is checked before invoking the next policy test. */
static SHELL_NONNULL(1) sg_error_t
    prior_charge_through(prior_success_query_t *q, uint16_t offset) {
  if (offset > SG_EFFECT_MAX_VISITS - q->visit_base)
    return SG_ERR_TRUNC;
  *q->visits = q->visit_base + offset;
  return SG_OK;
}

static SHELL_NONNULL(1, 2) sg_error_t
    prior_success_replay(prior_success_query_t *q,
                         const prior_success_trace_t *t) {
  for (uint16_t i = 0; i < t->count; ++i) {
    sg_error_t error = prior_charge_through(q, t->at[i]);
    if (error != SG_OK)
      return error;
    const shell_flow_point_t *point = &t->cursor.graph->points[t->point[i]];
    if (prior_success_at(q, point) || q->error != SG_OK)
      return q->error;
  }
  return prior_charge_through(q, t->total);
}

static SHELL_NONNULL(1, 2) sg_error_t
    prior_success_extend(prior_success_query_t *q, prior_success_trace_t *t) {
  /* A suspended setup or invocation follows its usual edges. A cut
   * is not a pause: use it only to advance to the next point now. */
  bool follow = true;
  for (;;) {
    uint16_t id = shell_flow_cursor_next(&t->cursor, follow);
    if (id == SHELL_FLOW_NO_POINT) {
      t->complete = true;
      return SG_OK;
    }
    sg_error_t error = prior_charge_through(q, ++t->total);
    if (error != SG_OK)
      return error;
    const shell_flow_point_t *point = &t->cursor.graph->points[id];
    follow = true;
    if (point->kind == SHELL_FLOW_INVOKE ||
        point->kind == SHELL_FLOW_FILE_SETUP) {
      uint16_t slot = t->count++;
      t->point[slot] = id;
      t->at[slot] = t->total;
      if (prior_success_at(q, point) || q->error != SG_OK)
        return q->error;
    } else if ((point->kind == SHELL_FLOW_RETURN_SUCCESS &&
                (t->return_mask & PRIOR_RAW_SUCCESS)) ||
               (point->kind == SHELL_FLOW_RETURN_FAILURE &&
                (t->return_mask & PRIOR_RAW_FAILURE))) {
      fact_truth_t guard = memoized_command_test(
          q->subjects, &q->graph->nodes[point->owner], t->verifier, &q->error);
      if (q->error != SG_OK)
        return q->error;
      follow = guard != FACT_YES;
    }
  }
}

typedef struct {
  prior_success_trace_t entry[2];
  uint8_t replace;
} prior_success_traces_t;

/* A verifier owns its cut frontier, even if the last target returned early.
 * Keep two bounded cursors hot for interleaved verifier scopes. */
static SHELL_NONNULL(1, 2, 3) prior_success_trace_t *prior_trace_for(
    prior_success_traces_t *traces, const st_policy_t *verifier,
    const shell_flow_graph_t *flow, uint8_t return_mask) {
  unsigned slot;
  if (traces->entry[0].verifier == verifier &&
      traces->entry[0].return_mask == return_mask)
    slot = 0;
  else if (traces->entry[1].verifier == verifier &&
           traces->entry[1].return_mask == return_mask)
    slot = 1;
  else {
    slot = traces->replace;
    prior_success_trace_t *trace = &traces->entry[slot];
    trace->verifier = verifier;
    trace->count = trace->total = 0;
    trace->complete = false;
    trace->return_mask = return_mask;
    shell_flow_cursor_init(&trace->cursor, flow, SHELL_FLOW_ENTRY_ID);
  }
  traces->replace = (uint8_t)(slot ^ 1u);
  return &traces->entry[slot];
}

typedef struct {
  uint16_t by_owner[SHELL_DEP_MAX_NODES];
  uint16_t unmodeled;
  bool any;
} setup_open_targets_t;

/* The canonical setup census supplies class and lexical scope for both
 * single-target and multi-target route obligations. */
static inline SHELL_NONNULL(1, 2, 3) fact_truth_t
    setup_open_matches(const shell_dep_graph_t *graph,
                       setup_open_index_t *opens,
                       const sg_effect_clause_t *clause, uint16_t slot,
                       effect_file_key_t *key) {
  const shell_dep_edge_t *edge = &graph->edges[opens->edges[slot]];
  fact_truth_t mode = clause->kind == SG_EFFECT_OUTPUT_OPEN_TRUNCATE
                          ? output_truncation(graph, edge)
                      : clause->kind == SG_EFFECT_OUTPUT_OPEN_NONAPPEND &&
                              output_edge_appends(edge)
                          ? FACT_NO
                          : FACT_YES;
  if (mode == FACT_NO)
    return FACT_NO;
  fact_truth_t scope = cached_open_scope_key(graph, opens, clause, slot, key);
  return mode < scope ? mode : scope;
}

typedef struct {
  uint16_t first, end;
} setup_open_span_t;

static SHELL_NONNULL(1, 2, 4) setup_open_span_t
    setup_open_target_span(const shell_dep_graph_t *graph,
                           const sg_effect_clause_t *clause,
                           const shell_flow_command_index_t *phases,
                           setup_open_index_t *opens) {
  bool input = clause->kind == SG_EFFECT_INPUT_OPEN;
  if (input)
    index_input_opens(graph, phases, opens);
  else
    index_setup_opens(graph, phases, opens);
  if (clause->path)
    prepare_open_scope(opens, clause);
  return input
             ? (setup_open_span_t){opens->count, (uint16_t)(opens->count +
                                                            opens->input_count)}
             : (setup_open_span_t){0, opens->count};
}

static SHELL_NONNULL(1, 2, 3) bool setup_open_target_selected(
    const shell_dep_graph_t *graph, const sg_effect_clause_t *clause,
    setup_open_index_t *opens, uint16_t slot, bool input, uint32_t document) {
  return original_open_mode_grade(graph->nodes[document].doc.path_open_mode,
                                  clause->path_open_modes) != FACT_NO &&
         (input ? cached_open_document(graph, opens, clause, document, NULL)
                : setup_open_matches(graph, opens, clause, slot, NULL)) !=
             FACT_NO;
}

/* Unkeyed phase queries need only one representative edge per
 * reached owner. The route stream owns occurrence counting. */
static SHELL_NONNULL(1, 2, 4, 5, 6) sg_error_t project_setup_open_targets(
    const shell_dep_graph_t *graph, const sg_effect_clause_t *clause,
    const shell_flow_command_index_t *phases, setup_open_index_t *opens,
    command_subject_index_t *subjects, setup_open_targets_t *targets) {
  memset(targets->by_owner, 0xff, graph->node_count * sizeof(uint16_t));
  targets->unmodeled = UINT16_MAX;
  targets->any = false;
  bool input = clause->kind == SG_EFFECT_INPUT_OPEN;
  setup_open_span_t span = setup_open_target_span(graph, clause, phases, opens);
  for (uint16_t slot = span.first; slot < span.end; ++slot) {
    uint16_t i = opens->edges[slot];
    const shell_dep_edge_t *edge = &graph->edges[i];
    uint32_t owner = input ? edge->to : edge->from;
    uint32_t document = input ? edge->from : edge->to;
    if (targets->by_owner[owner] != UINT16_MAX ||
        !setup_open_target_selected(graph, clause, opens, slot, input,
                                    document))
      continue;
    if (clause->owner_policy) {
      sg_error_t error = SG_OK;
      fact_truth_t subject = memoized_command_test(
          subjects, &graph->nodes[owner], clause->owner_policy, &error);
      if (error != SG_OK)
        return error;
      if (subject == FACT_NO)
        continue;
    }
    if (opens->phase_truth[slot] != FACT_YES) {
      targets->unmodeled = i;
      break;
    }
    targets->by_owner[owner] = i;
    targets->any = true;
  }
  return SG_OK;
}

enum {
  METADATA_PATH_BUCKETS = 128,
  METADATA_LINK_ID = 0x3fffu,
  METADATA_LINK_PRESENT = 1u << 14,
  METADATA_LINK_GROUP = 1u << 15,
};
_Static_assert(2u * SHELL_DEP_MAX_EDGES <= METADATA_LINK_ID,
               "metadata edge link");

typedef struct {
  shell_flow_file_predicate_index_t index;
  shell_flow_file_comparison_operands_t operands;
  uint16_t pipeline_edges[SHELL_DEP_MAX_NODES];
  uint16_t buckets[METADATA_PATH_BUCKETS], link[2u * SHELL_DEP_MAX_EDGES];
  shell_flow_point_set_t uncovered;
  const sg_effect_clause_t *path;
  const sg_effect_clause_t *test, *invalidator;
  uint8_t outcomes;
  bool index_ready, reset_captured;
  uint32_t scope_document; /* UINT32_MAX for a rule-authored absolute path. */
  /* Projected operand storage is local to the observation. Retain one
   * canonical key beside its cut, not borrowed pointers into that storage. */
  char operand_key[SG_EFFECT_MAX_PATH + 1u];
  size_t operand_key_length;
} prior_file_test_memo_t;

static SHELL_NONNULL(1) unsigned metadata_bucket(const char *path,
                                                 size_t length) {
  return (unsigned)XXH3_64bits(path, length) & (METADATA_PATH_BUCKETS - 1u);
}

/* Index only certified lexical observations. Collisions select candidates,
 * never establish identity. Reuse the retained document key; heap or arena
 * exhaustion in that cache only makes the same deterministic lookup colder. */
static SHELL_NONNULL(1, 2, 3) void metadata_bucket_edge(
    const shell_dep_graph_t *graph, document_key_context_t *keys,
    prior_file_test_memo_t *memo, uint16_t id, unsigned flags) {
  const shell_dep_edge_t *edge = &graph->edges[id];
  bool comparison = edge->type == SHELL_EDGE_FILE_COMPARE;
  /* Each ordered comparison can answer two subject-oriented queries.
   * Keep two links to the same observation, not two copies of its facts. */
  for (unsigned side = 0; side <= (unsigned)comparison; ++side) {
    unsigned link = id + side * graph->edge_count;
    if (memo->link[link] & METADATA_LINK_PRESENT) {
      memo->link[link] |= (uint16_t)flags;
      continue;
    }
    uint32_t doc = comparison ? memo->operands.doc[side][edge->to] : edge->to;
    effect_file_key_t scratch;
    document_key_view_t key = retained_document_key(graph, doc, keys, &scratch);
    if (key.length == FILE_KEY_UNKNOWN)
      continue;
    unsigned bucket = metadata_bucket(key.path, key.length);
    memo->link[link] =
        (uint16_t)(memo->buckets[bucket] | METADATA_LINK_PRESENT | flags);
    memo->buckets[bucket] = (uint16_t)(link + 1u);
  }
}

static SHELL_NONNULL(1, 2, 3, 4, 5, 6) void metadata_path_index_build(
    const shell_dep_graph_t *graph, const shell_flow_graph_t *flow,
    const shell_flow_point_set_t *reached, document_key_context_t *keys,
    const shell_flow_pipeline_status_index_t *pipeline,
    prior_file_test_memo_t *memo) {
  shell_flow_file_metadata_index_build(graph, flow, reached, &memo->index,
                                       &memo->operands);
  shell_flow_pipeline_file_metadata_index_build(
      graph, pipeline, memo->pipeline_edges, &memo->operands);
  shell_flow_metadata_group_index_t groups;
  shell_flow_metadata_group_index_build(graph, &memo->index, pipeline,
                                        &memo->operands, &groups);
  memset(memo->buckets, 0, sizeof memo->buckets);
  memset(memo->link, 0, 2u * graph->edge_count * sizeof memo->link[0]);
  for (uint32_t owner = 0; owner < graph->node_count; ++owner) {
    uint16_t edge = memo->index.edge[owner];
    if (edge != UINT16_MAX)
      metadata_bucket_edge(graph, keys, memo, edge, 0);
    edge = memo->pipeline_edges[owner];
    if (edge != UINT16_MAX)
      metadata_bucket_edge(graph, keys, memo, edge, 0);
  }
  for (uint16_t j = 0; j < groups.unary_count; ++j)
    metadata_bucket_edge(graph, keys, memo, groups.edge[j],
                         METADATA_LINK_GROUP);
  for (uint16_t j = 0; j < groups.comparison_count; ++j)
    metadata_bucket_edge(graph, keys, memo,
                         groups.edge[SHELL_DEP_MAX_EDGES - 1u - j],
                         METADATA_LINK_GROUP);
  memo->index_ready = true;
}

/* Both observation domains select the original metadata operation by
 * its kind and lexical operands, not by normal pipeline status. */
static SHELL_NONNULL(1, 2, 3, 4, 5, 6) bool prior_file_test_matches(
    const shell_dep_graph_t *graph, document_key_context_t *keys,
    const shell_flow_file_comparison_operands_t *operands,
    const shell_dep_edge_t *edge, const sg_effect_clause_t *path,
    const sg_effect_clause_t *test, bool comparison, bool swapped) {
  if (edge->type !=
      (comparison ? SHELL_EDGE_FILE_COMPARE : SHELL_EDGE_FILE_TEST))
    return false;
  uint32_t flag = test->file_predicate_flag;
  uint32_t left = edge->to;
  effect_file_key_t scratch;
  if (comparison) {
    uint32_t expected =
        swapped ? shell_dep_file_comparison_swapped(flag) : flag;
    if (graph->nodes[edge->to].file_comparison.predicates != expected)
      return false;
    uint8_t right = operands->doc[!swapped][edge->to];
    document_key_view_t baseline =
        retained_document_key(graph, right, keys, &scratch);
    if (test_file_identity(baseline.path, baseline.length, baseline.parent,
                           test) != FACT_YES)
      return false;
    left = operands->doc[swapped][edge->to];
  } else if ((edge->flags & ~SHELL_DEP_EDGE_FLAG_METADATA_LANES) != flag) {
    return false;
  }
  document_key_view_t file = retained_document_key(graph, left, keys, &scratch);
  return test_file_identity(file.path, file.length, file.parent, path) ==
         FACT_YES;
}

static SHELL_NONNULL(1, 3, 4, 5, 6) fact_truth_t
    selected_file_operand(const shell_dep_graph_t *graph, uint8_t owner,
                          const sg_effect_clause_t *clause,
                          operand_storage_t *storage,
                          const shell_dep_doc_t **document, sg_error_t *error,
                          command_subject_index_t *subjects);

/* A captured pathname open needs its actual setup phase. A write route
 * by itself instead needs a general command anchor. Distinguish an
 * omitted phase from one proven unreachable. */
static SHELL_NONNULL(1, 2) uint8_t
    freshness_output_phase(const shell_flow_command_index_t *commands,
                           const shell_dep_edge_t *edge, bool captured) {
  uint8_t owner = (uint8_t)edge->from;
  if (captured && edge->type == SHELL_EDGE_FD_OPEN)
    return commands->setup_status[owner];
  return shell_flow_command_has_anchor(commands, owner)
             ? SHELL_FLOW_SETUP_REACHED
             : SHELL_FLOW_SETUP_UNMODELED;
}

typedef struct {
  const sg_effect_clause_t *selector; /* Optional path-free invalidator. */
  setup_open_index_t *outputs; /* Non-NULL requests captured output resets. */
  const shell_flow_command_index_t *phases;
  command_subject_index_t *subjects;
} metadata_reset_query_t;

/* Share the original-file census and lexical document keys with the
 * artifact freshness rules. Only certified phases can place a reset;
 * an otherwise possible write with missing coverage prevents proof. */
static SHELL_NONNULL(1, 2, 3, 5, 6, 7, 8, 9, 10) sg_error_t
    metadata_reset_outputs(const shell_dep_graph_t *graph,
                           const shell_flow_graph_t *flow,
                           const sg_effect_clause_t *path,
                           const sg_effect_clause_t *baseline,
                           const metadata_reset_query_t *query,
                           shell_flow_point_set_t *roots, uint32_t *visits,
                           bool *unanchored,
                           const shell_flow_pipeline_status_index_t *pipeline,
                           shell_flow_owner_set_t *concurrent) {
  setup_open_index_t *outputs = query->outputs;
  if (!graph->output_opens_captured) {
    *unanchored = true;
    return SG_OK;
  }
  if (!outputs->ready) {
    if (graph->edge_count > SG_EFFECT_MAX_VISITS - *visits)
      return SG_ERR_TRUNC;
    *visits += graph->edge_count;
    index_setup_opens(graph, query->phases, outputs);
  }
  uint16_t count = (uint16_t)(outputs->count + outputs->other_count);
  unsigned charge =
      count + query->phases->setup_count + query->phases->invocation_count;
  if (charge > SG_EFFECT_MAX_VISITS - *visits)
    return SG_ERR_TRUNC;
  *visits += charge;
  shell_flow_owner_set_t writers = {0};
  for (uint16_t j = 0; j < count; ++j) {
    const shell_dep_edge_t *edge =
        &graph->edges[indexed_file_output(outputs, j)];
    uint8_t phase = freshness_output_phase(query->phases, edge, true);
    if (phase == SHELL_FLOW_SETUP_UNREACHED)
      continue;
    effect_file_key_t scratch;
    document_key_view_t key =
        retained_document_key(graph, edge->to, outputs->keys, &scratch);
    if (test_file_identity(key.path, key.length, key.parent, path) == FACT_NO &&
        (!baseline || test_file_identity(key.path, key.length, key.parent,
                                         baseline) == FACT_NO))
      continue;
    if (phase == SHELL_FLOW_SETUP_UNMODELED) {
      *unanchored = true;
      return SG_OK;
    }
    uint8_t owner = (uint8_t)edge->from;
    shell_flow_owner_insert(&writers, owner);
    uint8_t head = pipeline->head[owner];
    if (head != SHELL_FLOW_NO_OWNER)
      shell_flow_owner_insert(concurrent, head);
  }
  shell_flow_project_owners(flow, query->phases->setup,
                            query->phases->setup_count, &writers, roots);
  shell_flow_project_owners(flow, query->phases->invocation,
                            query->phases->invocation_count, &writers, roots);
  return SG_OK;
}

static SHELL_NONNULL(1, 2, 3, 4) fact_truth_t
    bound_route_scope(const shell_dep_graph_t *graph,
                      const shell_dep_cmd_t *cmd,
                      const sg_effect_clause_t *selector,
                      const document_key_view_t *view);

/* These queries all bind to post-setup lexical documents. Share the
 * finite standard-descriptor set, auxiliary mode filter, and scope
 * projection between selected targets and declared mutations. */
static SHELL_NONNULL(1, 2, 3) uint16_t
    metadata_binding_documents(const shell_dep_graph_t *graph,
                               const shell_dep_cmd_t *cmd,
                               const sg_effect_clause_t *selector) {
  if (auxiliary_route_binding_kind(selector->kind)) {
    unsigned slot = selector->auxiliary_descriptor - SHELL_DEP_LAUNCH_FD_FIRST;
    uint16_t file = cmd->launch_files[slot];
    return select_auxiliary_file(graph, file, selector, slot) == FACT_NO
               ? 0
               : launch_binding_documents(file, 0);
  }
  if (launch_output_binding_kind(selector->kind)) {
    unsigned lane = selector->output_descriptor - 1u;
    return launch_binding_documents(cmd->launch_output_files[lane],
                                    whole_launch_output_pair(cmd, lane));
  }
  return launch_binding_documents(common_launch_input_document(cmd),
                                  whole_launch_stdin_pair(cmd));
}

static SHELL_NONNULL(1, 2, 3) fact_truth_t
    metadata_binding_scope(const shell_dep_graph_t *graph,
                           const shell_dep_cmd_t *cmd,
                           const sg_effect_clause_t *selector,
                           document_key_view_t key) {
  return auxiliary_route_binding_kind(selector->kind)
             ? launch_path_selector_test(graph, cmd, selector, key)
             : bound_route_scope(graph, cmd, selector, &key);
}

/* An opaque lexical key can touch either operand. */
static SHELL_NONNULL(2) bool metadata_key_touches(
    document_key_view_t key, const sg_effect_clause_t *path,
    const sg_effect_clause_t *baseline) {
  return test_file_identity(key.path, key.length, key.parent, path) !=
             FACT_NO ||
         (baseline && test_file_identity(key.path, key.length, key.parent,
                                         baseline) != FACT_NO);
}

/* Compare only a certified pathname field. Opaque or malformed inputs
 * can touch either operand; an exact disjoint path disproves that role. */
static SHELL_NONNULL(1, 3) bool metadata_write_touches(
    const shell_dep_graph_t *graph, const shell_dep_doc_t *doc,
    const sg_effect_clause_t *path, const sg_effect_clause_t *baseline) {
  effect_file_key_t key = {.length = FILE_KEY_UNREAD};
  resolve_file_key(graph, doc, &key);
  return metadata_key_touches(
      (document_key_view_t){key.bytes, key.length, key.has_parent_component},
      path, baseline);
}

/* Exact argv framing owns the complete list. An independent delimiter
 * selects the claimed write fields, never an option's consumed value. */
static SHELL_NONNULL(1, 2, 3, 5, 6, 8) bool metadata_writer_touches(
    const shell_dep_graph_t *graph, const metadata_reset_query_t *query,
    const sg_effect_clause_t *path, const sg_effect_clause_t *baseline,
    operand_storage_t *storage, uint32_t *visits, uint8_t owner,
    sg_error_t *error) {
  const shell_dep_node_t *node = &graph->nodes[owner];
  if (node->type != SHELL_NODE_CMD || node->cmd.kind != SHELL_COMMAND_SIMPLE ||
      !node->cmd.token_count)
    return false;
  if (metadata_launch_binding_kind(query->selector->kind)) {
    uint16_t docs =
        metadata_binding_documents(graph, &node->cmd, query->selector);
    if (!docs ||
        memoized_command_test(query->subjects, node,
                              query->selector->owner_policy, error) == FACT_NO)
      return false;
    if (*error != SG_OK || docs == UINT16_MAX)
      return true;
    for (; docs; docs >>= 8) {
      if (*visits == SG_EFFECT_MAX_VISITS) {
        *error = SG_ERR_TRUNC;
        return true;
      }
      ++*visits;
      effect_file_key_t scratch;
      document_key_view_t key = retained_document_key(
          graph, (uint8_t)docs - 1u, query->subjects->document_keys, &scratch);
      if (metadata_binding_scope(graph, &node->cmd, query->selector, key) !=
              FACT_NO &&
          metadata_key_touches(key, path, baseline))
        return true;
    }
    return false;
  }
  if (query->selector->kind != SG_EFFECT_COMMAND_FILE_TAIL) {
    const shell_dep_doc_t *doc = NULL;
    fact_truth_t match = selected_file_operand(
        graph, owner, query->selector, storage, &doc, error, query->subjects);
    return match != FACT_NO &&
           (!doc || metadata_write_touches(graph, doc, path, baseline));
  }
  unsigned char argv[EFFECT_ARGV_CAPACITY];
  path_tail_t tail;
  fact_truth_t role =
      select_file_tail(node, query->selector, storage, query->subjects, argv,
                       &tail, error, NULL);
  if (role != FACT_YES || *error != SG_OK)
    return role != FACT_NO;
  shell_dep_doc_t doc;
  fact_truth_t field;
  while ((field = path_tail_next(&tail, &node->cmd, &doc)) != FACT_NO) {
    if (*visits == SG_EFFECT_MAX_VISITS) {
      *error = SG_ERR_TRUNC;
      return true;
    }
    ++*visits;
    if (field != FACT_YES ||
        metadata_write_touches(graph, &doc, path, baseline))
      return true;
  }
  return false;
}

/* A possibly mutating call starts a fresh uncovered route, even when it
 * subsequently fails. Unknown writes cannot be substituted for an exact
 * path. A retained match without an invocation phase prevents any proof. */
static SHELL_NONNULL(1, 2, 3, 4, 6, 7, 8, 9, 10) sg_error_t
    metadata_reset_roots(const shell_dep_graph_t *graph,
                         const shell_flow_graph_t *flow,
                         const sg_effect_clause_t *path,
                         const metadata_reset_query_t *query,
                         const sg_effect_clause_t *baseline,
                         shell_flow_point_set_t *roots, uint32_t *visits,
                         bool *unanchored,
                         const shell_flow_pipeline_status_index_t *pipeline,
                         shell_flow_owner_set_t *concurrent) {
  *unanchored = false;
  if (query->outputs) {
    sg_error_t error =
        metadata_reset_outputs(graph, flow, path, baseline, query, roots,
                               visits, unanchored, pipeline, concurrent);
    if (error != SG_OK || *unanchored)
      return error;
  }
  if (!query->selector)
    return SG_OK;
  unsigned charge = graph->node_count + query->phases->invocation_count;
  if (charge > SG_EFFECT_MAX_VISITS - *visits)
    return SG_ERR_TRUNC;
  *visits += charge;
  shell_flow_owner_set_t writers = {0};
  operand_storage_t storage;
  uint8_t limit = (uint8_t)graph->node_count;
  uint8_t owner = shell_flow_command_next_possible(query->phases, 0, limit);
  for (; owner != SHELL_FLOW_NO_OWNER;
       owner = shell_flow_command_next_possible(query->phases,
                                                (uint8_t)(owner + 1u), limit)) {
    sg_error_t error = SG_OK;
    bool touches = metadata_writer_touches(graph, query, path, baseline,
                                           &storage, visits, owner, &error);
    if (error != SG_OK)
      return error;
    if (!touches)
      continue;
    if (!shell_flow_command_is_invoked(query->phases, owner)) {
      *unanchored = true;
      return SG_OK;
    }
    shell_flow_owner_insert(&writers, owner);
    uint8_t head = pipeline->head[owner];
    if (head != SHELL_FLOW_NO_OWNER)
      shell_flow_owner_insert(concurrent, head);
  }
  shell_flow_project_owners(flow, query->phases->invocation,
                            query->phases->invocation_count, &writers, roots);
  return SG_OK;
}

typedef struct {
  shell_flow_edge_cuts_t cuts;
  shell_flow_point_set_t roots;
} metadata_cut_projection_t;

/* Each cut proves that the original operation returned its selected
 * result. A tail body may yield the same normal continuation as failed
 * setup, but only Shellsplit's body-qualified edge supplies that proof. */
static SHELL_NONNULL(1, 2, 3, 4, 5, 6, 7, 9, 10, 13) sg_error_t
    prior_file_test_cut(
        const shell_dep_graph_t *graph, const shell_flow_graph_t *flow,
        const shell_flow_point_set_t *reached, document_key_context_t *keys,
        prior_file_test_memo_t *memo, const sg_effect_clause_t *path,
        const sg_effect_clause_t *test, uint8_t outcomes,
        const shell_flow_pipeline_status_index_t *pipeline, uint32_t *visits,
        uint32_t scope_document, const shell_dep_doc_t *projected,
        const metadata_reset_query_t *reset,
        metadata_cut_projection_t *projection) {
  bool comparison = test->kind == SG_EFFECT_FILE_COMPARISON_RESULT;
  uint32_t flag = test->file_predicate_flag;
  effect_file_key_t scratch = {.length = FILE_KEY_UNREAD};
  if (projected) {
    resolve_file_key(graph, projected, &scratch);
    if (scratch.length == FILE_KEY_UNKNOWN || scratch.has_parent_component) {
      goto unresolved;
    }
  }
  if (!projection && memo->test && memo->test->kind == test->kind &&
      memo->test->file_predicate_flag == flag && memo->outcomes == outcomes &&
      memo->scope_document == scope_document &&
      memo->invalidator == reset->selector &&
      memo->reset_captured == (reset->outputs != NULL) &&
      (projected ? memo->operand_key_length == scratch.length &&
                       !memcmp(memo->operand_key, scratch.bytes, scratch.length)
                 : memo->operand_key_length == 0 &&
                       same_required_path(memo->path, path)) &&
      (!comparison ||
       (memo->test->setup_path_at_open_cwd == test->setup_path_at_open_cwd &&
        same_required_path(memo->test, test))))
    return SG_OK;
  sg_effect_clause_t absolute, absolute_observation;
  char observation_path[SG_EFFECT_MAX_PATH + 1u];
  const sg_effect_clause_t *observation = test;
  const sg_effect_clause_t *selected = path;
  if (projected || scope_document != UINT32_MAX) {
    document_key_view_t file =
        projected
            ? (document_key_view_t){scratch.bytes, scratch.length, false}
            : retained_document_key(graph, scope_document, keys, &scratch);
    const shell_dep_doc_t *doc =
        projected ? projected : &graph->nodes[scope_document].doc;
    /* A relative selector can pick different absolute files on different
     * routes through an unknown CWD. A representative edge cannot stand
     * for those other paths, even when its own spelling is absolute. */
    if (((path->setup_path_at_open_cwd || test->setup_path_at_open_cwd) &&
         (!doc->cwd_known || !doc->cwd_absolute)) ||
        file.parent || file.length == FILE_KEY_UNKNOWN) {
      goto unresolved;
    }
    unsigned charge = projection ? 0u : 3u * flow->point_count;
    if (charge > SG_EFFECT_MAX_VISITS - *visits)
      return SG_ERR_TRUNC;
    *visits += charge;
    absolute = *path;
    absolute.path = file.path;
    absolute.path_length = file.length;
    absolute.setup_path_at_open_cwd = false;
    absolute.file_path_match = SG_EFFECT_PATH_EXACT;
    selected = &absolute;
    if (test->setup_path_at_open_cwd) {
      const char *cwd = graph->cwd_buf.data + doc->cwd_offset;
      sg_effect_operand_bytes_t base = {cwd, strlen(cwd)};
      if (!relative_open_selector(base, test, observation_path,
                                  &absolute_observation)) {
        goto unresolved;
      }
      observation = &absolute_observation;
    }
  }
  if (!memo->index_ready) {
    /* Bound the shared comparison, standalone, and pipeline census walks.
     * Policies with no possible selected operation never start this work. */
    unsigned charge = 6u * graph->edge_count + 3u * graph->node_count;
    if (charge > SG_EFFECT_MAX_VISITS - *visits)
      return SG_ERR_TRUNC;
    *visits += charge;
    metadata_path_index_build(graph, flow, reached, keys, pipeline, memo);
  }
  shell_flow_point_set_t roots = {0};
  shell_flow_point_insert(&roots, SHELL_FLOW_ENTRY_ID);
  bool unanchored;
  shell_flow_owner_set_t concurrent = {0};
  sg_error_t reset_error = metadata_reset_roots(
      graph, flow, selected, reset, comparison ? observation : NULL, &roots,
      visits, &unanchored, pipeline, &concurrent);
  if (reset_error != SG_OK)
    return reset_error;
  if (unanchored)
    goto unresolved;
  shell_flow_edge_cuts_t cuts = {0};
  shell_flow_owner_set_t raw_success = {0}, raw_failure = {0};
  unsigned hash = metadata_bucket(selected->path, selected->path_length);
  uint16_t slot = memo->buckets[hash];
  while (slot) {
    if (*visits == SG_EFFECT_MAX_VISITS)
      return SG_ERR_TRUNC;
    ++*visits;
    uint16_t entry = slot - 1u;
    unsigned link = memo->link[entry];
    slot = (uint16_t)(link & METADATA_LINK_ID);
    bool swapped = entry >= graph->edge_count;
    uint16_t id = swapped ? entry - graph->edge_count : entry;
    const shell_dep_edge_t *edge = &graph->edges[id];
    if (!prior_file_test_matches(graph, keys, &memo->operands, edge, selected,
                                 observation, comparison, swapped))
      continue;
    uint8_t owner = (uint8_t)edge->from;
    const shell_dep_cmd_t *cmd = &graph->nodes[owner].cmd;
    bool grouped = link & METADATA_LINK_GROUP;
    uint8_t tail = grouped ? shell_flow_pipeline_file_observation_body_results(
                                 graph, pipeline, edge, outcomes)
                   : memo->pipeline_edges[owner] == id
                       ? shell_flow_file_metadata_body_results(cmd, outcomes)
                       : 0;
    /* An observation in a co-running stage cannot order itself after
     * the possible mutation, even when it determines the pipeline's result. */
    if (tail && shell_flow_owner_contains(&concurrent, pipeline->head[owner]))
      tail = 0;
    if (tail & SHELL_STATUS_SUCCESS)
      shell_flow_owner_insert(&raw_success, owner);
    if (tail & SHELL_STATUS_FAILURE)
      shell_flow_owner_insert(&raw_failure, owner);
    uint16_t at = memo->index.point[owner];
    if (at == SHELL_FLOW_NO_POINT ||
        (grouped ? memo->index.edge[owner] != UINT16_MAX
                 : memo->index.edge[owner] != id))
      continue;
    const shell_flow_point_t *point = &flow->points[at];
    for (uint8_t e = 0; e < point->successor_count; ++e) {
      uint8_t status =
          shell_flow_file_observation_edge_status(cmd, edge, flow, at, e);
      if (status && !(status & ~outcomes))
        shell_flow_point_insert(&cuts.edge[e], at);
    }
  }
  if (shell_flow_owner_next(&raw_success, 0) != SHELL_FLOW_NO_OWNER)
    shell_flow_pipeline_passive_tail_cuts(graph, flow, reached, pipeline,
                                          &raw_success, SHELL_STATUS_SUCCESS,
                                          &cuts);
  if (shell_flow_owner_next(&raw_failure, 0) != SHELL_FLOW_NO_OWNER)
    shell_flow_pipeline_passive_tail_cuts(graph, flow, reached, pipeline,
                                          &raw_failure, SHELL_STATUS_FAILURE,
                                          &cuts);
  if (projection) {
    projection->roots = roots;
    projection->cuts = cuts;
    return SG_OK;
  }
  shell_flow_forward_edge_cut_index(flow, &roots, &cuts, &memo->uncovered);
  memo->path = path;
  memo->invalidator = reset->selector;
  memo->reset_captured = reset->outputs != NULL;
  memo->scope_document = scope_document;
  memo->operand_key_length = projected ? scratch.length : 0;
  if (projected)
    memcpy(memo->operand_key, scratch.bytes, scratch.length);
  memo->test = test;
  memo->outcomes = outcomes;
  return SG_OK;

unresolved:
  if (projection) {
    *projection = (metadata_cut_projection_t){0};
    shell_flow_point_insert(&projection->roots, SHELL_FLOW_ENTRY_ID);
  } else {
    memo->uncovered = *reached;
    memo->test = NULL;
  }
  return SG_OK;
}

static uint8_t prior_observation_outcomes(sg_effect_action_t action) {
  uint8_t mask = prior_return_mask(action);
  return ((mask & PRIOR_RAW_SUCCESS) ? SHELL_STATUS_SUCCESS : 0u) |
         ((mask & PRIOR_RAW_FAILURE) ? SHELL_STATUS_FAILURE : 0u);
}

/* Accumulate only occupied bytes of the existing exact cut and root
 * sets. A tail plane stores at most one label word per edge/point, not
 * one closure or array of path bytes per operand. */
static SHELL_NONNULL(1, 3, 4) void metadata_project_plane_bit(
    const metadata_cut_projection_t *projection, uint64_t bit, uint64_t *seeds,
    shell_flow_edge_mask_t *edges, uint16_t points) {
  unsigned bytes = (points + 7u) / 8u;
  for (unsigned byte = 0; byte < bytes; ++byte) {
    unsigned roots = projection->roots.bits[byte];
    unsigned first = projection->cuts.edge[0].bits[byte];
    unsigned second = projection->cuts.edge[1].bits[byte];
    for (unsigned any = roots | first | second; any; any &= any - 1u) {
      unsigned offset = (unsigned)__builtin_ctz(any);
      unsigned mask = 1u << offset;
      unsigned point = byte * 8u + offset;
      if (roots & mask)
        seeds[point] |= bit;
      if (first & mask)
        edges[point].successor[0] |= bit;
      if (second & mask)
        edges[point].successor[1] |= bit;
    }
  }
}

/* Visit every admitted field and solve its edge-specific obligations in
 * planes. Preserve per-key invalidating invocations as independent roots.
 * Never collapse the proof of neighboring fields into one shared cut. */
static SHELL_NONNULL(1, 2, 3, 4, 5, 6, 8, 9, 10, 11, 12, 13, 14) sg_error_t
    prior_operand_tail_planes(
        const sg_effect_step_t *step, const shell_dep_graph_t *graph,
        const shell_flow_graph_t *flow, const shell_flow_point_set_t *reached,
        command_subject_index_t *subjects, prior_file_test_memo_t *memo,
        uint16_t at, const shell_flow_pipeline_status_index_t *pipeline,
        uint32_t *visits, const shell_dep_cmd_t *command, path_tail_t *tail,
        bool *uncovered, const metadata_reset_query_t *reset,
        flow_schedule_cache_t *schedule) {
  shell_flow_edge_mask_t edges[SHELL_FLOW_MAX_POINTS];
  uint64_t seeds[SHELL_FLOW_MAX_POINTS];
  uint16_t offsets[SHELL_FLOW_MAX_POINTS + 1u];
  uint8_t labels[64];
  unsigned count = 0;
  bool end = false;
  do {
    if (flow->point_count > SG_EFFECT_MAX_VISITS - *visits)
      return SG_ERR_TRUNC;
    *visits += flow->point_count;
    memset(edges, 0, flow->point_count * sizeof(*edges));
    memset(seeds, 0, flow->point_count * sizeof(*seeds));
    count = 0;
    for (; count < 64u; ++count) {
      shell_dep_doc_t doc;
      fact_truth_t field = path_tail_next(tail, command, &doc);
      if (field == FACT_NO) {
        end = true;
        break;
      }
      if (*visits == SG_EFFECT_MAX_VISITS)
        return SG_ERR_TRUNC;
      ++*visits;
      if (field != FACT_YES)
        return SG_OK;
      metadata_cut_projection_t projection;
      sg_error_t error = prior_file_test_cut(
          graph, flow, reached, subjects->document_keys, memo,
          &step->rule.first, &step->rule.second,
          prior_observation_outcomes(step->rule.action), pipeline, visits,
          UINT32_MAX, &doc, reset, &projection);
      if (error != SG_OK)
        return error;
      metadata_project_plane_bit(&projection, UINT64_C(1) << count, seeds,
                                 edges, flow->point_count);
      labels[count] = (uint8_t)(count + 1u);
    }
    if (!count)
      break;
    for (uint16_t p = 0; p <= flow->point_count; ++p)
      offsets[p] = p <= at ? 0 : (uint16_t)count;
    ensure_flow_schedule(flow, reached, schedule);
    if (shell_flow_mask_edge_barrier(flow, &schedule->value, seeds, offsets,
                                     labels, edges, 1) != SHELL_FLOW_NO_POINT)
      return SG_OK;
  } while (!end);
  *uncovered = false;
  return SG_OK;
}

/* A complete declared suffix is a set of simultaneous use obligations,
 * not alternatives. A result for one path cannot discharge the rest.
 * When flow is NULL, reached and pipeline are also NULL and any
 * selected tail remains unproved. */
static SHELL_NONNULL(1, 2, 5, 6, 9, 11, 12, 13) sg_error_t prior_operand_tail(
    const sg_effect_step_t *step, const shell_dep_graph_t *graph,
    const shell_flow_graph_t *flow, const shell_flow_point_set_t *reached,
    command_subject_index_t *subjects, prior_file_test_memo_t *memo,
    uint16_t at, const shell_flow_pipeline_status_index_t *pipeline,
    uint32_t *visits, uint8_t owner, bool *uncovered,
    const metadata_reset_query_t *reset, flow_schedule_cache_t *schedule) {
  const sg_effect_clause_t *target = &step->rule.first;
  const shell_dep_node_t *node = &graph->nodes[owner];
  unsigned char argv[EFFECT_ARGV_CAPACITY];
  operand_storage_t storage;
  path_tail_t tail;
  sg_error_t error = SG_OK;
  fact_truth_t subject = select_file_tail(node, target, &storage, subjects,
                                          argv, &tail, &error, NULL);
  if (error != SG_OK)
    return error;
  *uncovered = subject != FACT_NO;
  if (subject != FACT_YES || !flow)
    return SG_OK;
  if (tail.remainder.offset < tail.remainder.length)
    return prior_operand_tail_planes(step, graph, flow, reached, subjects, memo,
                                     at, pipeline, visits, &node->cmd, &tail,
                                     uncovered, reset, schedule);
  shell_dep_doc_t doc;
  fact_truth_t field;
  while ((field = path_tail_next(&tail, &node->cmd, &doc)) != FACT_NO) {
    if (*visits == SG_EFFECT_MAX_VISITS)
      return SG_ERR_TRUNC;
    ++*visits;
    if (field != FACT_YES)
      return SG_OK;
    error = prior_file_test_cut(
        graph, flow, reached, subjects->document_keys, memo, target,
        &step->rule.second, prior_observation_outcomes(step->rule.action),
        pipeline, visits, UINT32_MAX, &doc, reset, NULL);
    if (error != SG_OK || shell_flow_point_contains(&memo->uncovered, at))
      return error;
  }
  *uncovered = false;
  return SG_OK;
}

/* Check the lexical file selected at invocation, after descriptor setup.
 * Unlike a declaration of one argv operand, a final standard descriptor
 * may have a complete set of alternative documents. Every applicable
 * alternative needs a proof; a guard for one name cannot stand in for another.
 */
static SHELL_NONNULL(1, 2, 5, 9, 10, 11) sg_error_t prior_launch_file_binding(
    const sg_effect_step_t *step, const shell_dep_graph_t *graph,
    const shell_flow_graph_t *flow, const shell_flow_point_set_t *reached,
    prior_file_test_memo_t *memo,
    const shell_flow_pipeline_status_index_t *pipeline, uint8_t owner,
    uint16_t at, uint32_t *visits, const metadata_reset_query_t *reset,
    bool *uncovered) {
  const sg_effect_clause_t *target = &step->rule.first;
  const shell_dep_node_t *node = &graph->nodes[owner];
  uint16_t docs = metadata_binding_documents(graph, &node->cmd, target);
  *uncovered = false;
  if (!docs)
    return SG_OK;
  sg_error_t error = SG_OK;
  fact_truth_t subject = memoized_command_test(reset->subjects, node,
                                               target->owner_policy, &error);
  if (error != SG_OK || subject == FACT_NO)
    return error;
  *uncovered = true;
  if (!flow || docs == UINT16_MAX)
    return SG_OK;
  for (; docs; docs >>= 8) {
    if (*visits == SG_EFFECT_MAX_VISITS)
      return SG_ERR_TRUNC;
    ++*visits;
    uint32_t document = (uint8_t)docs - 1u;
    effect_file_key_t scratch;
    document_key_view_t key = retained_document_key(
        graph, document, reset->subjects->document_keys, &scratch);
    if (metadata_binding_scope(graph, &node->cmd, target, key) == FACT_NO)
      continue;
    error = prior_file_test_cut(
        graph, flow, reached, reset->subjects->document_keys, memo, target,
        &step->rule.second, prior_observation_outcomes(step->rule.action),
        pipeline, visits, document, NULL, reset, NULL);
    if (error != SG_OK || shell_flow_point_contains(&memo->uncovered, at))
      return error;
  }
  *uncovered = false;
  return SG_OK;
}

/* A configured exact path makes the check conditional on that path.
 * Otherwise derive an exact lexical key from each admitted operand.
 * Both require a modeled invocation, not the command's setup. */
static SHELL_NONNULL(1, 2, 5, 6, 7, 8, 10, 12) sg_error_t
    eval_prior_operand_test(
        const sg_effect_step_t *step, const shell_dep_graph_t *graph,
        const shell_flow_graph_t *flow,
        const shell_flow_command_index_t *phases,
        command_subject_index_t *subjects, prior_file_test_memo_t *memo,
        sg_effect_result_t *best, int *rank,
        const shell_flow_point_set_t *reached, uint32_t *visits,
        const shell_flow_pipeline_status_index_t *pipeline,
        flow_schedule_cache_t *schedule, setup_open_index_t *opens) {
  const sg_effect_clause_t *target = &step->rule.first;
  uint16_t count = flow ? phases->invocation_count : graph->node_count;
  const metadata_reset_query_t reset = {
      step->rule.invalidator,
      step->rule.metadata_reset_on_output ? opens : NULL, phases, subjects};
  bool cut_ready = false;
  operand_storage_t storage;
  for (uint16_t i = 0; i < count; ++i) {
    uint16_t at = flow ? phases->invocation[i] : SHELL_FLOW_NO_POINT;
    uint8_t owner = flow ? flow->points[at].owner : (uint8_t)i;
    if (!flow) {
      const shell_dep_node_t *node = &graph->nodes[owner];
      if (node->type != SHELL_NODE_CMD ||
          node->cmd.kind != SHELL_COMMAND_SIMPLE || !node->cmd.token_count)
        continue;
    }
    if (cut_ready && !shell_flow_point_contains(&memo->uncovered, at))
      continue;
    if (metadata_launch_binding_kind(target->kind) ||
        (!target->path && target->kind == SG_EFFECT_COMMAND_FILE_TAIL)) {
      bool uncovered;
      sg_error_t error =
          metadata_launch_binding_kind(target->kind)
              ? prior_launch_file_binding(step, graph, flow, reached, memo,
                                          pipeline, owner, at, visits, &reset,
                                          &uncovered)
              : prior_operand_tail(step, graph, flow, reached, subjects, memo,
                                   at, pipeline, visits, owner, &uncovered,
                                   &reset, schedule);
      if (error != SG_OK)
        return error;
      if (!uncovered)
        continue;
      consider(best, rank, step, FACT_UNKNOWN, UINT32_MAX, UINT32_MAX, owner,
               UINT32_MAX);
      break;
    }
    const shell_dep_doc_t *doc;
    sg_error_t error = SG_OK;
    fact_truth_t selected =
        target->kind == SG_EFFECT_COMMAND_FILE_TAIL
            ? selected_file_tail_scope(graph, target, owner, &storage, visits,
                                       &error, subjects, NULL)
            : selected_file_operand(graph, owner, target, &storage, &doc,
                                    &error, subjects);
    if (error != SG_OK)
      return error;
    if (selected == FACT_NO)
      continue;
    bool can_project = !target->path && selected == FACT_YES;
    if (flow && (target->path || can_project)) {
      error = prior_file_test_cut(
          graph, flow, reached, subjects->document_keys, memo, target,
          &step->rule.second, prior_observation_outcomes(step->rule.action),
          pipeline, visits, UINT32_MAX, can_project ? doc : NULL, &reset, NULL);
      if (error != SG_OK)
        return error;
      cut_ready = target->path != NULL;
      if (!shell_flow_point_contains(&memo->uncovered, at))
        continue;
    }
    consider(best, rank, step, FACT_UNKNOWN, UINT32_MAX, UINT32_MAX, owner,
             UINT32_MAX);
    break;
  }
  return SG_OK;
}

static SHELL_NONNULL(1, 2, 6, 7, 8, 9, 10, 11, 13) sg_error_t
    eval_prior_file_test(
        const sg_effect_step_t *step, const shell_dep_graph_t *graph,
        const shell_flow_graph_t *flow, const shell_flow_point_set_t *reached,
        const shell_flow_command_index_t *phases, setup_open_index_t *opens,
        command_subject_index_t *subjects, prior_file_test_memo_t *memo,
        uint32_t *visits, sg_effect_result_t *best, int *rank,
        const shell_flow_pipeline_status_index_t *pipeline,
        flow_schedule_cache_t *schedule) {
  const sg_effect_clause_t *target = &step->rule.first;
  if (target->kind == SG_EFFECT_COMMAND_FILE_OPERAND ||
      target->kind == SG_EFFECT_COMMAND_FILE_TAIL ||
      metadata_launch_binding_kind(target->kind)) {
    unsigned charge = graph->node_count + (flow ? 3u * flow->point_count : 0u);
    if (charge > SG_EFFECT_MAX_VISITS - *visits)
      return SG_ERR_TRUNC;
    *visits += charge;
    return eval_prior_operand_test(step, graph, flow, phases, subjects, memo,
                                   best, rank, reached, visits, pipeline,
                                   schedule, opens);
  }
  bool input = target->kind == SG_EFFECT_INPUT_OPEN;
  if (!(input ? graph->input_opens_captured : graph->output_opens_captured)) {
    consider(best, rank, step, FACT_UNKNOWN, UINT32_MAX, UINT32_MAX, UINT32_MAX,
             UINT32_MAX);
    return SG_OK;
  }
  unsigned charge = graph->edge_count +
                    (flow ? graph->node_count + 3u * flow->point_count : 0u);
  if (charge > SG_EFFECT_MAX_VISITS - *visits)
    return SG_ERR_TRUNC;
  *visits += charge;
  bool by_occurrence = target->setup_path_at_open_cwd ||
                       scope_path_match(target) != SG_EFFECT_PATH_EXACT;
  const metadata_reset_query_t reset = {
      step->rule.invalidator,
      step->rule.metadata_reset_on_output ? opens : NULL, phases, subjects};
  setup_open_span_t span = setup_open_target_span(graph, target, phases, opens);
  uint16_t setup_point[SHELL_DEP_MAX_NODES];
  if (flow) {
    /* Only a census entry with FACT_YES accesses its recorded point. */
    for (uint16_t j = 0; j < phases->setup_count; ++j) {
      uint16_t at = phases->setup[j];
      setup_point[flow->points[at].owner] = at;
    }
  }
  for (uint16_t slot = span.first; slot < span.end; ++slot) {
    uint16_t edge = opens->edges[slot];
    const shell_dep_edge_t *open = &graph->edges[edge];
    uint32_t owner = input ? open->to : open->from;
    uint32_t doc = input ? open->from : open->to;
    if (!setup_open_target_selected(graph, target, opens, slot, input, doc))
      continue;
    if (target->owner_policy) {
      sg_error_t error = SG_OK;
      fact_truth_t subject = memoized_command_test(
          subjects, &graph->nodes[owner], target->owner_policy, &error);
      if (error != SG_OK)
        return error;
      if (subject == FACT_NO)
        continue;
    }
    if (flow && opens->phase_truth[slot] == FACT_YES) {
      /* Several selected opens can belong to the same setup phase.
       * Each must have proof of its own lexical pathname, not just
       * whichever path happens to appear first in the graph. */
      sg_error_t error = prior_file_test_cut(
          graph, flow, reached, subjects->document_keys, memo, target,
          &step->rule.second, prior_observation_outcomes(step->rule.action),
          pipeline, visits, by_occurrence ? doc : UINT32_MAX, NULL, &reset,
          NULL);
      if (error != SG_OK)
        return error;
      if (!shell_flow_point_contains(&memo->uncovered, setup_point[owner]))
        continue;
    }
    consider(best, rank, step, FACT_UNKNOWN, edge, UINT32_MAX, owner,
             UINT32_MAX);
    break;
  }
  return SG_OK;
}

static const shell_flow_pipeline_phase_t pipeline_completion_phase[5] = {
    SHELL_FLOW_PIPELINE_PHASE_RAW_SUCCESS,
    SHELL_FLOW_PIPELINE_PHASE_RAW_FAILURE,
    SHELL_FLOW_PIPELINE_PHASE_SETUP_SUCCESS,
    SHELL_FLOW_PIPELINE_PHASE_SETUP_FAILURE,
    SHELL_FLOW_PIPELINE_PHASE_RAW_RETURN,
};
_Static_assert(SG_EFFECT_PIPELINE_AFTER_RAW_SUCCESS == 1 &&
                   SG_EFFECT_PIPELINE_AFTER_RAW_RETURN ==
                       sizeof pipeline_completion_phase /
                           sizeof pipeline_completion_phase[0],
               "compiled pipeline completion phase order");

static SHELL_NONNULL(1, 2, 3, 4) fact_truth_t
    pipeline_member_subject(const shell_dep_node_t *node,
                            const sg_effect_clause_t *clause,
                            command_subject_index_t *subjects,
                            sg_error_t *error, fact_truth_t redirect_scope);

typedef struct {
  const sg_effect_clause_t *selector;
  shell_flow_point_set_t uncovered;
  uint8_t outcomes, phase;
} prior_pipeline_memo_t;

/* A pipeline is a verifier only on its own selected completion edge.
 * With a condition on an original phase, a completion shared by that
 * phase and an unrelated setup or outcome cannot discharge the proof. */
static SHELL_NONNULL(1, 2, 3, 4, 5, 6, 8, 10) sg_error_t
    prepare_prior_pipeline_cut(const shell_dep_graph_t *graph,
                               const shell_flow_graph_t *flow,
                               const shell_flow_point_set_t *reached,
                               const shell_flow_pipeline_status_index_t *status,
                               command_subject_index_t *subjects,
                               const sg_effect_clause_t *role, uint8_t outcomes,
                               const shell_flow_command_index_t *commands,
                               const shell_flow_reverse_t *reverse,
                               prior_pipeline_memo_t *memo, uint8_t phase) {
  bool passive = passive_pipeline_body_kind(role->kind);
  if (memo->selector && memo->outcomes == outcomes && memo->phase == phase &&
      same_pipeline_selector(memo->selector, role))
    return SG_OK;
  shell_flow_owner_set_t selected = {0};
  sg_error_t error = SG_OK;
  for (uint32_t i = 0; i < graph->node_count; ++i) {
    uint8_t head = status->head[i];
    const shell_dep_node_t *node = &graph->nodes[i];
    if (head == SHELL_FLOW_NO_OWNER)
      continue;
    if (passive) {
      shell_command_kind_t kind = role->kind == SG_EFFECT_PIPE_ARITHMETIC_BODY
                                      ? SHELL_COMMAND_ARITHMETIC
                                      : SHELL_COMMAND_CONDITIONAL;
      if (node->cmd.kind == kind)
        shell_flow_owner_insert(&selected, (uint8_t)i);
      continue;
    }
    if (!(status->normal_return[head] & outcomes) ||
        node->cmd.kind != SHELL_COMMAND_SIMPLE || !node->cmd.token_count)
      continue;
    uint8_t owner = phase ? (uint8_t)i : head;
    if (shell_flow_owner_contains(&selected, owner))
      continue;
    if (pipeline_member_subject(node, role, subjects, &error, FACT_YES) ==
        FACT_YES)
      shell_flow_owner_insert(&selected, owner);
    if (error != SG_OK)
      return error;
  }
  shell_flow_edge_cuts_t cuts = {0};
  if (passive)
    shell_flow_pipeline_passive_body_cuts(graph, flow, reached, status,
                                          &selected, outcomes, &cuts);
  else if (phase)
    shell_flow_pipeline_phase_continuation_cuts(
        graph, flow, commands, reverse, &selected,
        pipeline_completion_phase[phase - 1u], outcomes, &cuts);
  else
    shell_flow_pipeline_continuation_cuts(flow, reached, status, &selected,
                                          outcomes, &cuts);
  shell_flow_point_set_t roots = {0};
  shell_flow_point_insert(&roots, SHELL_FLOW_ENTRY_ID);
  shell_flow_forward_edge_cut_index(flow, &roots, &cuts, &memo->uncovered);
  memo->selector = role;
  memo->outcomes = outcomes;
  memo->phase = phase;
  return SG_OK;
}

/* flow and phases are NULL when Shellsplit could not certify the shape.
 * Phases are needed only for a setup-target query. */
static SHELL_NONNULL(1, 2, 4, 5, 6, 7, 8, 9, 11, 14) sg_error_t
    eval_prior_success(const sg_effect_step_t *step, const shell_dep_graph_t *g,
                       const shell_flow_graph_t *flow, uint32_t *visits,
                       sg_effect_result_t *best, int *rank,
                       prior_success_traces_t *traces,
                       prior_success_results_t *results,
                       command_subject_index_t *subjects,
                       const shell_flow_command_index_t *phases,
                       setup_open_index_t *opens,
                       const shell_flow_point_set_t *reached,
                       const shell_flow_pipeline_status_index_t *pipeline,
                       prior_pipeline_memo_t *pipeline_memo,
                       const shell_flow_reverse_t *reverse) {
  const sg_effect_clause_t *target = &step->rule.first;
  const st_policy_t *verifier = step->rule.second.owner_policy;
  bool input_open = target->kind == SG_EFFECT_INPUT_OPEN;
  bool open_target = input_open || output_open_kind(target->kind);
  /* Byte routes omit overwritten or closed bindings. Their absence cannot
   * discharge a strict open obligation, even when there is no edge witness. */
  if (open_target &&
      !(input_open ? g->input_opens_captured : g->output_opens_captured)) {
    consider(best, rank, step, FACT_UNKNOWN, UINT32_MAX, UINT32_MAX, UINT32_MAX,
             UINT32_MAX);
    return SG_OK;
  }
  sg_effect_kind_t role = step->rule.second.kind;
  bool pipeline_guard = prior_pipeline_role_kind(role);
  uint8_t return_mask = prior_return_mask(step->rule.action);
  enum {
    PRIOR_PIPELINE_COMPLETION = 1u << 2,
    PRIOR_PASSIVE_CONDITIONAL = 1u << 6,
    PRIOR_PASSIVE_ARITHMETIC = 1u << 7,
  };
  uint8_t memo_mask = return_mask |
                      (pipeline_guard ? PRIOR_PIPELINE_COMPLETION : 0u) |
                      ((uint8_t)step->rule.pipeline_completion_phase << 3u);
  if (passive_pipeline_body_kind(role))
    memo_mask |= role == SG_EFFECT_PIPE_CONDITIONAL_BODY
                     ? PRIOR_PASSIVE_CONDITIONAL
                     : PRIOR_PASSIVE_ARITHMETIC;
  prior_success_result_t *memo =
      prior_result_for(results, target, &step->rule.second, memo_mask);
  uint8_t witness;
  uint16_t edge;
  if (memo->target) {
    if (memo->spent > SG_EFFECT_MAX_VISITS - *visits)
      return SG_ERR_TRUNC;
    *visits += memo->spent;
    witness = memo->owner;
    edge = memo->edge;
  } else {
    uint32_t before = *visits;
    prior_success_query_t q = {.step = step,
                               .graph = g,
                               .visits = visits,
                               .error = SG_OK,
                               .subjects = subjects,
                               .witness = SHELL_FLOW_NO_OWNER,
                               .edge = UINT16_MAX};
    setup_open_targets_t targets;
    if (open_target) {
      if (g->edge_count > SG_EFFECT_MAX_VISITS - *visits)
        return SG_ERR_TRUNC;
      *visits += g->edge_count;
      sg_error_t error = project_setup_open_targets(g, target, phases, opens,
                                                    subjects, &targets);
      if (error != SG_OK)
        return error;
      if (targets.unmodeled != UINT16_MAX) {
        q.edge = targets.unmodeled;
        q.witness =
            (uint8_t)(input_open ? g->edges[q.edge].to : g->edges[q.edge].from);
      } else if (targets.any) {
        q.open_edges = targets.by_owner;
      }
    }
    q.visit_base = *visits;
    if (flow && (!open_target || q.open_edges) &&
        q.witness == SHELL_FLOW_NO_OWNER) {
      if (pipeline_guard) {
        unsigned charge = g->node_count + 4u * flow->point_count;
        if (charge > SG_EFFECT_MAX_VISITS - *visits)
          return SG_ERR_TRUNC;
        *visits += charge;
        uint8_t outcomes =
            (return_mask & PRIOR_RAW_SUCCESS ? SHELL_STATUS_SUCCESS : 0u) |
            (return_mask & PRIOR_RAW_FAILURE ? SHELL_STATUS_FAILURE : 0u);
        sg_error_t error = prepare_prior_pipeline_cut(
            g, flow, reached, pipeline, subjects, &step->rule.second, outcomes,
            phases, reverse, pipeline_memo,
            step->rule.pipeline_completion_phase);
        if (error != SG_OK)
          return error;
        const uint16_t *points =
            open_target ? phases->setup : phases->invocation;
        uint16_t count =
            open_target ? phases->setup_count : phases->invocation_count;
        for (uint16_t j = 0; j < count; ++j) {
          uint16_t at = points[j];
          if (shell_flow_point_contains(&pipeline_memo->uncovered, at) &&
              (prior_success_at(&q, &flow->points[at]) || q.error != SG_OK))
            break;
        }
      } else {
        prior_success_trace_t *trace =
            prior_trace_for(traces, verifier, flow, return_mask);
        sg_error_t error = prior_success_replay(&q, trace);
        if (error != SG_OK)
          return error;
        if (q.witness == SHELL_FLOW_NO_OWNER && !trace->complete) {
          error = prior_success_extend(&q, trace);
          if (error != SG_OK)
            return error;
        }
      }
    } else if (!open_target) {
      for (uint32_t i = 0; i < g->node_count; ++i) {
        const shell_dep_node_t *node = &g->nodes[i];
        if (node->type != SHELL_NODE_CMD ||
            node->cmd.kind != SHELL_COMMAND_SIMPLE || !node->cmd.token_count)
          continue;
        if (++*visits > SG_EFFECT_MAX_VISITS)
          return SG_ERR_TRUNC;
        if (prior_success_target(&q, (uint8_t)i) || q.error != SG_OK)
          break;
      }
    }
    if (q.error != SG_OK)
      return q.error;
    witness = q.witness;
    edge = q.edge;
    *memo = (prior_success_result_t){
        target,  &step->rule.second, (uint16_t)(*visits - before), edge,
        witness, memo_mask};
  }
  if (witness != SHELL_FLOW_NO_OWNER)
    consider(best, rank, step, FACT_UNKNOWN,
             edge == UINT16_MAX ? UINT32_MAX : edge, UINT32_MAX, witness,
             UINT32_MAX);
  return SG_OK;
}

/* An unresolved in-scope command cannot prove an operand. Opaque wrappers
 * are unknown even if their literal outer argv does not match the subject. */
static SHELL_NONNULL(1, 3, 4, 5, 6) fact_truth_t
    selected_file_operand(const shell_dep_graph_t *graph, uint8_t owner,
                          const sg_effect_clause_t *clause,
                          operand_storage_t *storage,
                          const shell_dep_doc_t **document, sg_error_t *error,
                          command_subject_index_t *subjects) {
  effect_fact_t fact;
  if (!project_operand(graph, owner, clause->operand_model, true, &fact,
                       storage, error, subjects))
    return FACT_NO;
  if (*error != SG_OK)
    return FACT_UNKNOWN;
  const shell_dep_node_t *node = &graph->nodes[owner];
  if (!direct_operand_owner(&node->cmd))
    return FACT_UNKNOWN;
  *document = fact.document;
  fact_truth_t path = fact.certainty;
  if (path == FACT_YES && clause->path)
    path = path_test(graph, fact.document, clause);
  if (path == FACT_NO)
    return FACT_NO;
  fact_truth_t subject =
      modeled_operand_subject(node, clause, fact.shape, error, subjects);
  return subject < path ? subject : path;
}

/* An admitted suffix is a union of declared input fields, not alternative
 * invocations. One exact member can establish the join; an unknown candidate
 * cannot suppress that positive witness. */
static SHELL_NONNULL(1, 2, 3, 4, 5, 6, 7, 8) fact_truth_t
    output_input_tail_join(const shell_dep_graph_t *graph,
                           const shell_dep_edge_t *edge,
                           const sg_effect_clause_t *input,
                           operand_storage_t *storage,
                           effect_file_key_t *open_key,
                           command_subject_index_t *subjects, uint32_t *visits,
                           sg_error_t *error) {
  const shell_dep_node_t *node = &graph->nodes[edge->from];
  if (node->type != SHELL_NODE_CMD)
    return FACT_UNKNOWN;
  path_tail_t tail;
  unsigned char argv[EFFECT_ARGV_CAPACITY];
  fact_truth_t selected = select_file_tail(node, input, storage, subjects, argv,
                                           &tail, error, NULL);
  if (selected != FACT_YES)
    return selected;
  resolve_file_key(graph, &graph->nodes[edge->to].doc, open_key);
  if (open_key->length == FILE_KEY_UNKNOWN || open_key->has_parent_component)
    return FACT_UNKNOWN;
  fact_truth_t result = FACT_NO, field;
  shell_dep_doc_t doc;
  while ((field = path_tail_next(&tail, &node->cmd, &doc)) != FACT_NO) {
    if (*visits == SG_EFFECT_MAX_VISITS) {
      *error = SG_ERR_TRUNC;
      return FACT_UNKNOWN;
    }
    ++*visits;
    effect_file_key_t key;
    key.length = FILE_KEY_UNREAD;
    resolve_file_key(graph, field == FACT_YES ? &doc : NULL, &key);
    if (key.length == FILE_KEY_UNKNOWN || key.has_parent_component)
      result = FACT_UNKNOWN;
    else if (key.length == open_key->length &&
             !memcmp(key.bytes, open_key->bytes, key.length))
      return FACT_YES;
  }
  return result;
}

/* The open fixes the owner before operand selection. This is the same
 * lexical FILE join used elsewhere, not a byte-route or filesystem test. */
static SHELL_NONNULL(1, 2, 3, 4, 5, 6, 7) fact_truth_t
    output_input_join(const shell_dep_graph_t *graph,
                      const sg_effect_rule_t *rule,
                      const shell_dep_edge_t *edge, effect_file_key_t *open_key,
                      command_subject_index_t *subjects, uint32_t *visits,
                      sg_error_t *error) {
  operand_storage_t storage;
  const sg_effect_clause_t *input = &rule->second;
  if (input->kind == SG_EFFECT_COMMAND_FILE_TAIL)
    return output_input_tail_join(graph, edge, input, &storage, open_key,
                                  subjects, visits, error);
  const shell_dep_node_t *node = &graph->nodes[edge->from];
  const shell_dep_doc_t *operand = NULL;
  fact_truth_t selected;
  bool auxiliary = auxiliary_route_binding_kind(input->kind);
  if (auxiliary || launch_input_binding_kind(input->kind)) {
    if (node->type != SHELL_NODE_CMD)
      return FACT_UNKNOWN;
    selected =
        memoized_command_test(subjects, node, input->owner_policy, error);
    if (*error != SG_OK || selected == FACT_NO)
      return selected;
    uint16_t files;
    if (auxiliary) {
      unsigned slot = input->auxiliary_descriptor - SHELL_DEP_LAUNCH_FD_FIRST;
      uint16_t file = node->cmd.launch_files[slot];
      fact_truth_t mode = select_auxiliary_file(graph, file, input, slot);
      if (mode == FACT_NO)
        return FACT_NO;
      if (mode < selected)
        selected = mode;
      files = launch_binding_documents(file, 0);
    } else {
      files = launch_binding_documents(common_launch_input_document(&node->cmd),
                                       whole_launch_stdin_pair(&node->cmd));
    }
    if (!files)
      return FACT_NO;
    if (files == UINT16_MAX)
      return FACT_UNKNOWN;
    sg_effect_clause_t lexical;
    if (input->kind == SG_EFFECT_COMMAND_STDIN_FILE_IN_CWD_TREE) {
      if (!launch_cwd_tree(graph, &node->cmd, &lexical))
        return FACT_UNKNOWN;
      input = &lexical;
    }

    /* Only a path admitted by the input selector can be clobbered under
     * this rule. Test scope and identity for the same candidate, without
     * reading a retained setup document twice or assuming which fd wins. */
    unsigned grades = 0;
    do {
      effect_file_key_t scratch;
      document_key_view_t file = retained_document_key(
          graph, (uint8_t)files - 1u, subjects->document_keys, &scratch);
      fact_truth_t match =
          auxiliary
              ? launch_path_selector_test(graph, &node->cmd, input, file)
              : test_file_identity(file.path, file.length, file.parent, input);
      if (match != FACT_NO) {
        resolve_file_key(graph, &graph->nodes[edge->to].doc, open_key);
        if (open_key->length == FILE_KEY_UNKNOWN ||
            file.length == FILE_KEY_UNKNOWN)
          match = FACT_UNKNOWN;
        else if (!equal_operand_bytes(
                     (sg_effect_operand_bytes_t){file.path, file.length},
                     (sg_effect_operand_bytes_t){open_key->bytes,
                                                 open_key->length}))
          match = FACT_NO;
      }
      grades |= 1u << match;
      files >>= 8;
    } while (files);
    if (grades == (1u << FACT_NO))
      return FACT_NO;
    return grades == (1u << FACT_YES) ? selected : FACT_UNKNOWN;
  }
  selected = selected_file_operand(graph, (uint8_t)edge->from, input, &storage,
                                   &operand, error, subjects);
  if (selected == FACT_NO || !operand)
    return selected;
  effect_fact_t left = {.owner = edge->from,
                        .document = &graph->nodes[edge->to].doc};
  effect_fact_t right = {.owner = edge->from, .document = operand};
  effect_file_key_t operand_key;
  operand_key.length = FILE_KEY_UNREAD;
  fact_truth_t same =
      join_test(graph, rule->join, &left, &right, open_key, &operand_key);
  return selected < same ? selected : same;
}

typedef struct {
  shell_flow_reverse_t reverse;
  shell_flow_point_set_t uncut, last_cuts, last_bypass, exit_points;
  shell_flow_dominators_t completion;
  uint8_t singleton_misses, exit_mask;
  uint16_t roots[3], root_count;
  bool uncut_ready, last_cut_ready, reverse_ready, completion_ready,
      exits_ready;
} cleanup_flow_index_t;

/* A memo stores the result of an exact pair, not the policy verdict.
 * Work accounting remains the census cost of the uncached query. */
typedef struct {
  const sg_effect_clause_t *create, *cleanup;
  uint16_t spent;
  uint8_t owner, returns;
  bool requires_success;
} keyed_cleanup_memo_t;

typedef struct {
  const uint16_t *points;
  uint16_t count;
} command_phase_span_t;

static SHELL_NONNULL(1) command_phase_span_t
    invocation_or_success_span(const shell_flow_command_index_t *commands,
                               bool requires_success) {
  return requires_success ? (command_phase_span_t){commands->success,
                                                   commands->success_count}
                          : (command_phase_span_t){commands->invocation,
                                                   commands->invocation_count};
}

typedef struct {
  const shell_flow_command_index_t *commands;
  uint16_t count, success_count;
} cleanup_seed_view_t;

static uint8_t cleanup_creator_returns(sg_effect_action_t action) {
  switch (action) {
  case SG_EFFECT_REQUIRE_CLEANUP_AFTER_CREATOR_FAILURE:
    return PRIOR_RAW_FAILURE;
  case SG_EFFECT_REQUIRE_CLEANUP_AFTER_CREATOR_RETURN:
    return PRIOR_RAW_SUCCESS | PRIOR_RAW_FAILURE;
  default:
    return PRIOR_RAW_SUCCESS;
  }
}

/* A cleanup after a raw return cannot be satisfied by the creator
 * invocation itself, even when it also matches the cleanup role. */
static SHELL_NONNULL(1) cleanup_seed_view_t
    cleanup_seeds(const shell_flow_command_index_t *commands, uint8_t returns) {
  uint16_t success =
      (returns & PRIOR_RAW_SUCCESS) ? commands->success_count : 0;
  uint16_t failure =
      (returns & PRIOR_RAW_FAILURE) ? commands->failure_count : 0;
  return (cleanup_seed_view_t){commands, (uint16_t)(success + failure),
                               success};
}

static inline uint16_t cleanup_seed_at(cleanup_seed_view_t seeds, uint16_t j) {
  uint16_t success = seeds.success_count;
  return j < success ? seeds.commands->success[j]
                     : seeds.commands->failure[j - success];
}

/* A few one-off singleton cuts do not justify building a whole tree.
 * Once promoted, reuse it for both singleton and uncut queries. General
 * cut sets still require the existing reverse worklist. */
enum { CLEANUP_POSTDOM_THRESHOLD = 8 };

static SHELL_NONNULL(1, 2) void ensure_cleanup_exits(
    const shell_flow_graph_t *flow, cleanup_flow_index_t *index) {
  if (index->exits_ready)
    return;
  uint16_t roots[3];
  uint16_t count = shell_flow_completion_roots(flow, roots);
  index->root_count = 0;
  index->exit_points = (shell_flow_point_set_t){0};
  for (uint16_t j = 0; j < count; ++j) {
    uint16_t at = roots[j];
    unsigned bit =
        at == SHELL_FLOW_EXIT_SUCCESS_ID   ? SG_EFFECT_CLEANUP_EXIT_SUCCESS
        : at == SHELL_FLOW_EXIT_FAILURE_ID ? SG_EFFECT_CLEANUP_EXIT_FAILURE
                                           : SG_EFFECT_CLEANUP_EXIT_TERMINATED;
    if (index->exit_mask & bit) {
      index->roots[index->root_count++] = at;
      shell_flow_point_insert(&index->exit_points, at);
    }
  }
  index->exits_ready = true;
}

/* Incoming topology is independent of the chosen completion roots.
 * Only their closures, cuts and answers need to be rebuilt. */
static SHELL_NONNULL(1) bool select_cleanup_exits(cleanup_flow_index_t *index,
                                                  uint8_t mask) {
  mask = mask ? mask : SG_EFFECT_CLEANUP_EXIT_ALL;
  if (index->exit_mask == mask)
    return false;
  index->exit_mask = mask;
  index->exits_ready = index->uncut_ready = index->last_cut_ready =
      index->completion_ready = false;
  index->singleton_misses = 0;
  return true;
}

static SHELL_NONNULL(1, 2) void ensure_cleanup_reverse(
    const shell_flow_graph_t *flow, cleanup_flow_index_t *index) {
  ensure_cleanup_exits(flow, index);
  if (!index->reverse_ready) {
    shell_flow_reverse_build(flow, &index->reverse);
    index->reverse_ready = true;
  }
}

/* Shared uncut completion closure for both route budgets and cleanup. */
static SHELL_NONNULL(1, 2) const shell_flow_point_set_t *cleanup_uncut(
    const shell_flow_graph_t *flow, cleanup_flow_index_t *index) {
  ensure_cleanup_reverse(flow, index);
  if (!index->uncut_ready) {
    shell_flow_reverse_index(flow, &index->reverse, index->roots,
                             index->root_count, &index->uncut);
    index->uncut_ready = true;
  }
  return &index->uncut;
}

static SHELL_NONNULL(1, 2) void ensure_cleanup_completion(
    const shell_flow_graph_t *flow, cleanup_flow_index_t *index) {
  if (!index->completion_ready) {
    ensure_cleanup_reverse(flow, index);
    shell_flow_postdominators_build(flow, &index->reverse, index->roots,
                                    index->root_count, &index->completion);
    index->completion_ready = true;
  }
}

/* The caller zeroes its entire cut bitmap, including padding bits. */
static SHELL_NONNULL(1, 2, 3) bool cleanup_cut_cached(
    const shell_flow_graph_t *flow, const cleanup_flow_index_t *index,
    const shell_flow_point_set_t *cuts) {
  return index->last_cut_ready &&
         shell_flow_point_sets_equal(flow, cuts, &index->last_cuts);
}

/* NULL means the completion tree answers this query: singleton or uncut. */
static SHELL_NONNULL(1, 2) const shell_flow_point_set_t *cleanup_bypass(
    const shell_flow_graph_t *flow, cleanup_flow_index_t *index,
    const shell_flow_point_set_t *cuts, uint16_t singleton) {
  ensure_cleanup_reverse(flow, index);
  bool cached = cuts && cleanup_cut_cached(flow, index, cuts);
  if (singleton != SHELL_FLOW_NO_POINT && !cached && !index->completion_ready &&
      ++index->singleton_misses == CLEANUP_POSTDOM_THRESHOLD)
    ensure_cleanup_completion(flow, index);
  if (index->completion_ready && (!cuts || singleton != SHELL_FLOW_NO_POINT))
    return NULL;
  if (cuts) {
    size_t bytes = (flow->point_count + 7u) / 8u;
    if (!cached) {
      shell_flow_reverse_cut_index(flow, &index->reverse, index->roots,
                                   index->root_count, cuts,
                                   &index->last_bypass);
      memcpy(index->last_cuts.bits, cuts->bits, bytes);
      index->last_cut_ready = true;
    }
    return &index->last_bypass;
  }
  return cleanup_uncut(flow, index);
}

/* An uncut/query-specific bitmap and a completion tree give the same
 * answer. Keep the singleton interpretation common to both cleanup forms. */
static SHELL_NONNULL(1) bool cleanup_has_bypass(
    const cleanup_flow_index_t *index, const shell_flow_point_set_t *bypass,
    uint16_t at, uint16_t singleton) {
  return bypass ? shell_flow_point_contains(bypass, at)
                : (shell_flow_reachable(&index->completion, at) &&
                   (singleton == SHELL_FLOW_NO_POINT ||
                    !shell_flow_dominates(&index->completion, singleton, at)));
}

/* The same operand selection drives role queries; this helper does not
 * require callers to keep the extracted document after checking it. */
static SHELL_NONNULL(1, 3, 4, 5, 6) fact_truth_t
    file_role_match(const shell_dep_graph_t *graph, uint8_t owner,
                    const sg_effect_clause_t *clause,
                    operand_storage_t *storage, sg_error_t *error,
                    command_subject_index_t *subjects) {
  const shell_dep_doc_t *unused;
  return selected_file_operand(graph, owner, clause, storage, &unused, error,
                               subjects);
}

typedef struct {
  const shell_flow_point_set_t *bypass;
  uint16_t singleton;
} cleanup_cut_t;

/* A return can both discharge an earlier obligation and create a new one.
 * The latter must see a later cleanup, not its own raw success. */
static SHELL_NONNULL(1, 2) bool creator_cleanup_bypass(
    const shell_flow_graph_t *flow, const cleanup_flow_index_t *index,
    const shell_flow_point_set_t *bypass, uint16_t at, uint16_t singleton,
    bool requires_success) {
  if (!requires_success)
    return cleanup_has_bypass(index, bypass, at, singleton);
  const shell_flow_point_t *point = &flow->points[at];
  for (uint16_t j = 0; j < point->successor_count; ++j)
    if (cleanup_has_bypass(index, bypass, point->successor[j], singleton))
      return true;
  return false;
}

/* The seeds may be raw command returns or descriptor setup. In either
 * case only an invocation with a proven declared operand cuts a route. */
static SHELL_NONNULL(1, 2, 4, 5, 6, 7) sg_error_t
    file_cleanup_cut(const shell_dep_graph_t *graph,
                     const shell_flow_graph_t *flow, command_phase_span_t stops,
                     const sg_effect_clause_t *clean,
                     cleanup_flow_index_t *index,
                     command_subject_index_t *subjects, cleanup_cut_t *out) {
  shell_flow_point_set_t cuts = {0};
  operand_storage_t storage;
  sg_error_t error = SG_OK;
  unsigned count = 0;
  uint16_t first = SHELL_FLOW_NO_POINT;
  for (uint16_t j = 0; j < stops.count; ++j) {
    uint16_t i = stops.points[j];
    uint8_t owner = flow->points[i].owner;
    fact_truth_t cleanup =
        file_role_match(graph, owner, clean, &storage, &error, subjects);
    if (error != SG_OK)
      return error;
    if (cleanup == FACT_YES) {
      shell_flow_point_insert(&cuts, i);
      ++count;
      first = i;
    }
  }
  out->singleton = count == 1 ? first : SHELL_FLOW_NO_POINT;
  out->bypass =
      cleanup_bypass(flow, index, count ? &cuts : NULL, out->singleton);
  return SG_OK;
}

/* A NULL flow selects the conservative retained-occurrence fallback, which
 * does not read commands or the cleanup index. */
static SHELL_NONNULL(1, 2, 4, 5, 6, 7, 8) sg_error_t
    eval_cleanup(const sg_effect_step_t *step, const shell_dep_graph_t *graph,
                 const shell_flow_graph_t *flow,
                 const shell_flow_command_index_t *commands,
                 cleanup_flow_index_t *index, uint32_t *visits,
                 sg_effect_result_t *best, int *rank,
                 command_subject_index_t *subjects) {
  const sg_effect_clause_t *create = &step->rule.first,
                           *clean = &step->rule.second;
  unsigned size = flow ? flow->point_count : graph->node_count;
  /* Charge the graph census, even when it yields no operand candidates. */
  if (size > SG_EFFECT_MAX_VISITS - *visits)
    return SG_ERR_TRUNC;
  *visits += size;
  sg_error_t error = SG_OK;
  operand_storage_t storage;
  shell_flow_owner_set_t creators = {0};
  bool any = false;
  uint8_t witness = SHELL_FLOW_NO_OWNER;
  unsigned candidates = flow ? commands->invocation_count : size;
  for (uint16_t j = 0; j < candidates; ++j) {
    uint16_t i = flow ? commands->invocation[j] : j;
    uint8_t owner = flow ? flow->points[i].owner : (uint8_t)i;
    fact_truth_t creation =
        file_role_match(graph, owner, create, &storage, &error, subjects);
    if (error != SG_OK)
      return error;
    if (creation == FACT_UNKNOWN || (creation == FACT_YES && !flow)) {
      witness = owner;
      break;
    }
    if (!flow)
      continue;
    if (creation == FACT_YES) {
      shell_flow_owner_insert(&creators, owner);
      any = true;
    }
  }
  if (witness == SHELL_FLOW_NO_OWNER && any) {
    if (size > SG_EFFECT_MAX_VISITS - *visits)
      return SG_ERR_TRUNC;
    *visits += size;
    cleanup_cut_t cut;
    error = file_cleanup_cut(graph, flow,
                             invocation_or_success_span(
                                 commands, step->rule.cleanup_requires_success),
                             clean, index, subjects, &cut);
    if (error != SG_OK)
      return error;
    cleanup_seed_view_t seeds =
        cleanup_seeds(commands, cleanup_creator_returns(step->rule.action));
    for (uint16_t j = 0; j < seeds.count; ++j) {
      uint16_t i = cleanup_seed_at(seeds, j);
      const shell_flow_point_t *point = &flow->points[i];
      if (!shell_flow_owner_contains(&creators, point->owner))
        continue;
      if (creator_cleanup_bypass(flow, index, cut.bypass, i, cut.singleton,
                                 step->rule.cleanup_requires_success)) {
        witness = point->owner;
        break;
      }
    }
  }
  if (witness != SHELL_FLOW_NO_OWNER)
    consider(best, rank, step, FACT_UNKNOWN, UINT32_MAX, UINT32_MAX, witness,
             UINT32_MAX);
  return SG_OK;
}

typedef struct {
  shell_flow_point_set_t roots, cuts, reached;
  bool ready;
} forward_cut_memo_t;

/* A closure is independent of the consumer question. Cache by the actual
 * reachability seeds and cuts, not an operand model or rule identity. */
static SHELL_NONNULL(1, 2, 3, 4) const shell_flow_point_set_t
    *memoized_forward_cut(const shell_flow_graph_t *flow,
                          const shell_flow_point_set_t *roots,
                          const shell_flow_point_set_t *cuts,
                          forward_cut_memo_t *memo) {
  if (!memo->ready || !shell_flow_point_sets_equal(flow, roots, &memo->roots) ||
      !shell_flow_point_sets_equal(flow, cuts, &memo->cuts)) {
    shell_flow_forward_cut_index(flow, roots, cuts, &memo->reached);
    memo->roots = *roots;
    memo->cuts = *cuts;
    memo->ready = true;
  }
  return &memo->reached;
}

/* Multiple policy roles can ask different questions of the same cut. */
static inline SHELL_NONNULL(1, 2, 3, 4, 5) uint16_t
    forward_cut_witness(const shell_flow_graph_t *flow,
                        const shell_flow_point_set_t *roots,
                        const shell_flow_point_set_t *cuts,
                        const shell_flow_point_set_t *targets,
                        forward_cut_memo_t *memo) {
  return shell_flow_first_intersection(
      flow, targets, memoized_forward_cut(flow, roots, cuts, memo));
}

typedef struct {
  /* Borrowed compiled role, valid for the current lexical path. */
  const sg_effect_clause_t *clause;
  shell_flow_point_set_t possible_invocations, success_cuts;
  shell_flow_owner_set_t proved_owners;
  bool cuts_ready, has_success;
} file_flow_role_t;

typedef struct {
  const char *path; /* Borrowed installed path; NULL until populated. */
  size_t path_length;
  shell_flow_point_set_t clobber_roots;
  file_flow_role_t roles[2];
  forward_cut_memo_t forward;
  setup_open_index_t *outputs; /* Borrowed shared per-evaluation census. */
  bool unanchored;
} freshness_index_t;

/* A represented output or open can spoil the version even if setup later
 * fails. Share the possible clobber owners by exact installed path; never
 * infer filesystem identity from a lexical key. */
static SHELL_NONNULL(1, 2, 3, 4, 5, 6) sg_error_t
    freshness_clobbers(const shell_dep_graph_t *graph,
                       const shell_flow_graph_t *flow,
                       const shell_flow_command_index_t *commands,
                       const sg_effect_clause_t *clause,
                       freshness_index_t *index, uint32_t *visits) {
  if (graph->edge_count > SG_EFFECT_MAX_VISITS - *visits)
    return SG_ERR_TRUNC;
  *visits += graph->edge_count;
  if (index->path && index->path_length == clause->path_length &&
      !memcmp(index->path, clause->path, clause->path_length))
    return SG_OK;
  index->path = clause->path;
  index->roles[0].clause = index->roles[1].clause = NULL;
  index->path_length = clause->path_length;
  shell_flow_owner_set_t clobber = {0};
  memset(&index->clobber_roots, 0, sizeof index->clobber_roots);
  shell_flow_point_insert(&index->clobber_roots, SHELL_FLOW_ENTRY_ID);
  index->unanchored = false;
  setup_open_index_t *outputs = index->outputs;
  index_setup_opens(graph, commands, outputs);
  prepare_open_scope(outputs, clause);
  uint16_t count = (uint16_t)(outputs->count + outputs->other_count);
  for (uint16_t i = 0; i < count; ++i) {
    const shell_dep_edge_t *output =
        &graph->edges[indexed_file_output(outputs, i)];
    uint8_t owner = (uint8_t)output->from;
    uint8_t phase =
        freshness_output_phase(commands, output, graph->output_opens_captured);
    if (phase == SHELL_FLOW_SETUP_UNREACHED)
      continue;
    if ((phase == SHELL_FLOW_SETUP_UNMODELED ||
         !shell_flow_owner_contains(&clobber, owner)) &&
        cached_open_scope(graph, outputs, clause, i) != FACT_NO) {
      shell_flow_owner_insert(&clobber, owner);
      index->unanchored |= phase == SHELL_FLOW_SETUP_UNMODELED;
    }
  }
  /* An open may have changed the path before a later setup failure.
   * Incorporate both certified phases in this path-specific seed set. */
  shell_flow_project_owners(flow, commands->setup, commands->setup_count,
                            &clobber, &index->clobber_roots);
  shell_flow_project_owners(flow, commands->invocation,
                            commands->invocation_count, &clobber,
                            &index->clobber_roots);
  return SG_OK;
}

/* Path equality is established by freshness_clobbers. Copying an operand
 * model into the immutable plan must not prevent reuse of equal models. */
static SHELL_NONNULL(1,
                     2) bool same_file_flow_role(const sg_effect_clause_t *a,
                                                 const sg_effect_clause_t *b) {
  return a == b || (a->owner_policy == b->owner_policy &&
                    equal_operand_model(a->operand_model, b->operand_model));
}

/* The second role can reuse the first even before the census runs. On a
 * miss keep the other role's pinned slot. Rule identity is not part of
 * the key: both roles ask the same file-operand question. */
static SHELL_NONNULL(1, 2, 4) file_flow_role_t *freshness_role_slot(
    freshness_index_t *index, const sg_effect_clause_t *clause,
    const file_flow_role_t *pinned, bool *miss) {
  for (unsigned j = 0; j < 2; ++j) {
    file_flow_role_t *role = &index->roles[j];
    if (role->clause && same_file_flow_role(role->clause, clause)) {
      *miss = false;
      return role;
    }
  }
  unsigned replace = pinned ? pinned == &index->roles[0]
                            : index->roles[0].clause && !index->roles[1].clause;
  file_flow_role_t *role = &index->roles[replace];
  *role = (file_flow_role_t){.clause = clause};
  *miss = true;
  return role;
}

static SHELL_NONNULL(1, 2, 5, 6, 7) sg_error_t
    freshness_record_role(const shell_dep_graph_t *graph,
                          file_flow_role_t *role, uint16_t point, uint8_t owner,
                          operand_storage_t *storage, sg_error_t *error,
                          command_subject_index_t *subjects) {
  fact_truth_t match =
      file_role_match(graph, owner, role->clause, storage, error, subjects);
  if (match != FACT_NO)
    shell_flow_point_insert(&role->possible_invocations, point);
  if (match == FACT_YES)
    shell_flow_owner_insert(&role->proved_owners, owner);
  return *error;
}

/* Start at entry without a produced version. A possibly overwriting
 * invocation invalidates that version; only a proven successful producer
 * is a barrier. A reached consumer on the cut graph still lacks proof. */
static SHELL_NONNULL(1, 2, 5, 6, 7, 8) sg_error_t
    fresh_file_witness(const sg_effect_step_t *step,
                       const shell_dep_graph_t *graph,
                       const shell_flow_graph_t *flow,
                       const shell_flow_command_index_t *commands,
                       freshness_index_t *index, uint32_t *visits,
                       uint8_t *owner_out, command_subject_index_t *subjects) {
  unsigned size = flow ? flow->point_count : graph->node_count;
  if (size > SG_EFFECT_MAX_VISITS - *visits)
    return SG_ERR_TRUNC;
  *visits += size;
  sg_error_t error = SG_OK;
  operand_storage_t storage;
  uint8_t witness = SHELL_FLOW_NO_OWNER, candidate = SHELL_FLOW_NO_OWNER;
  uint8_t first_consumer = SHELL_FLOW_NO_OWNER;
  bool missing_capture =
      step->rule.action == SG_EFFECT_REQUIRE_FRESH_FILE_CAPTURED &&
      !graph->output_opens_captured;
  shell_flow_point_set_t consumers = {0};
  unsigned candidates = flow ? commands->invocation_count : size;
  for (uint16_t j = 0; j < candidates; ++j) {
    uint16_t i = flow ? commands->invocation[j] : j;
    uint8_t owner = flow ? flow->points[i].owner : (uint8_t)i;
    fact_truth_t match = file_role_match(graph, owner, &step->rule.first,
                                         &storage, &error, subjects);
    if (error != SG_OK)
      return error;
    if (match == FACT_NO)
      continue;
    if (match == FACT_UNKNOWN || !flow || missing_capture) {
      witness = owner;
      goto done;
    }
    if (candidate == SHELL_FLOW_NO_OWNER)
      first_consumer = owner;
    candidate = owner;
    shell_flow_point_insert(&consumers, i);
  }
  if (candidate == SHELL_FLOW_NO_OWNER)
    goto done;

  error = freshness_clobbers(graph, flow, commands, &step->rule.first, index,
                             visits);
  if (error != SG_OK)
    return error;

  const sg_effect_clause_t *invalidate = step->rule.invalidator;
  bool scan_producer, scan_invalidator = false;
  file_flow_role_t *producer =
      freshness_role_slot(index, &step->rule.second, NULL, &scan_producer);
  file_flow_role_t *invalidator =
      invalidate
          ? freshness_role_slot(index, invalidate, producer, &scan_invalidator)
          : NULL;
  if (scan_producer || scan_invalidator) {
    for (uint16_t j = 0; j < commands->invocation_count; ++j) {
      uint16_t i = commands->invocation[j];
      uint8_t owner = flow->points[i].owner;
      if (scan_producer &&
          freshness_record_role(graph, producer, i, owner, &storage, &error,
                                subjects) != SG_OK)
        return error;
      if (scan_invalidator &&
          freshness_record_role(graph, invalidator, i, owner, &storage, &error,
                                subjects) != SG_OK)
        return error;
    }
  }
  shell_flow_point_set_t roots = index->clobber_roots;
  shell_flow_point_union(flow, &roots, &producer->possible_invocations);
  if (invalidator && invalidator != producer)
    shell_flow_point_union(flow, &roots, &invalidator->possible_invocations);
  /* Roots are entry-reachable; unreachable returns cannot affect the
   * cut query. Only producer success, not invalidator success, repairs it. */
  if (!producer->cuts_ready) {
    producer->has_success = shell_flow_project_owners(
        flow, commands->success, commands->success_count,
        &producer->proved_owners, &producer->success_cuts);
    producer->cuts_ready = true;
  }
  if (index->unanchored) {
    witness = candidate; /* Retained writes without a certified CFG phase. */
    goto done;
  }
  if (!producer->has_success) {
    /* All candidate consumers were reached by the existing entry index. */
    witness = first_consumer;
    goto done;
  }
  uint16_t first = forward_cut_witness(flow, &roots, &producer->success_cuts,
                                       &consumers, &index->forward);
  if (first != SHELL_FLOW_NO_POINT)
    witness = flow->points[first].owner;

done:
  *owner_out = witness;
  return SG_OK;
}

/* At most one label per command and at least one free slot. Identity is
 * checked against the exact normalized bytes; the hash only chooses a slot. */
#define ROUTE_KEY_SLOTS 256u
#define ROUTE_KEY_BYTES 8192u
_Static_assert(SHELL_DEP_MAX_NODES <= ROUTE_KEY_SLOTS / 2u &&
                   SHELL_DEP_MAX_NODES <= 253u && ROUTE_KEY_BYTES <= UINT16_MAX,
               "route key label and arena bounds");

/* One plane per 64 lexical or declared byte identities. */
enum { ROUTE_KEY_PLANES = (SHELL_DEP_MAX_NODES + 63u) / 64u };

typedef struct {
  uint16_t offset, length;
  uint8_t label;
} route_key_slot_t;

typedef struct {
  route_key_slot_t slots[ROUTE_KEY_SLOTS];
  char bytes[ROUTE_KEY_BYTES];
  uint16_t used;
  uint8_t count;
} route_keys_t;

static SHELL_NONNULL(1) void route_keys_init(route_keys_t *keys) {
  keys->used = keys->count = 0;
}

/* A lookup never creates an identity. The empty slot is also the insertion
 * position when a caller is collecting new obligations. */
static SHELL_NONNULL(1, 2) size_t
    route_key_slot(const route_keys_t *keys, const char *bytes, uint16_t len) {
  size_t slot = XXH3_64bits(bytes, len) & (ROUTE_KEY_SLOTS - 1u);
  while (keys->slots[slot].label) {
    const route_key_slot_t *e = &keys->slots[slot];
    if (e->length == len && !memcmp(keys->bytes + e->offset, bytes, len))
      break;
    slot = (slot + 1u) & (ROUTE_KEY_SLOTS - 1u);
  }
  return slot;
}

static SHELL_NONNULL(1, 2) uint8_t
    route_key_label(route_keys_t *keys, const char *bytes, uint16_t len) {
  if (!keys->count) {
    if (len > ROUTE_KEY_BYTES)
      return 0;
    memset(keys->slots, 0, sizeof(keys->slots));
  }
  size_t slot = route_key_slot(keys, bytes, len);
  if (keys->slots[slot].label)
    return keys->slots[slot].label;
  /* A multi-role consumer can present more labels than there are owners.
   * Keep the same bounded table and leave overflow unresolved. */
  if (keys->count == SHELL_DEP_MAX_NODES || len > ROUTE_KEY_BYTES - keys->used)
    return 0;
  memcpy(keys->bytes + keys->used, bytes, len);
  uint8_t label = ++keys->count;
  keys->slots[slot] = (route_key_slot_t){keys->used, len, label};
  keys->used += len;
  return label;
}

static SHELL_NONNULL(1, 2) uint8_t
    route_key_lookup(const route_keys_t *keys, const char *bytes,
                     uint16_t length) {
  return keys->count ? keys->slots[route_key_slot(keys, bytes, length)].label
                     : 0;
}

/* Zero is a known nonmatch. An unresolved byte or file identity cannot
 * act as a proof barrier and may invalidate every candidate. */
enum { ROUTE_KEY_UNRESOLVED = UINT8_MAX };

static SHELL_NONNULL(1, 2, 3) uint8_t
    classified_file_target(const shell_dep_graph_t *graph,
                           const shell_dep_doc_t *doc, route_keys_t *keys,
                           bool create, bool canonical) {
  char path[SG_EFFECT_MAX_PATH + 1u];
  shell_dep_file_identity_t identity;
  if (!resolved_effect_path(graph, doc, path, &identity) ||
      (canonical && identity.has_parent_component))
    return ROUTE_KEY_UNRESOLVED;
  uint16_t n = (uint16_t)identity.length;
  return create ? route_key_label(keys, path, n)
                : route_key_lookup(keys, path, n);
}

typedef struct {
  uint8_t labels[SHELL_FLOW_MAX_POINTS];
  uint16_t witness[ROUTE_LABEL_QUERY_COUNT];
  uint16_t known;
  /* Smallest proved passing occurrence limit, or zero if none.
   * Only byte-equal label projections may share this implication. */
  uint8_t proved_attempt_limit;
} route_label_memo_t;

_Static_assert(ROUTE_LABEL_QUERY_COUNT <= 16, "route memo mask width");

static SHELL_NONNULL(1, 2) void prepare_route_labels(route_label_memo_t *memo,
                                                     const uint8_t *labels,
                                                     size_t count) {
  if (!memo->known || memcmp(labels, memo->labels, count)) {
    memcpy(memo->labels, labels, count);
    memo->known = 0;
    memo->proved_attempt_limit = 0;
  }
}

/* These unary selectors consume the same operand projection. Compare
 * fields, not backing allocations or padding in copied model records. */
static SHELL_NONNULL(1,
                     2) bool equal_route_selector(const sg_effect_clause_t *a,
                                                  const sg_effect_clause_t *b) {
  if (a->kind == SG_EFFECT_COMMAND_ARGV_TAIL)
    return same_argv_property(a, b);
  return a->kind == b->kind && a->owner_policy == b->owner_policy &&
         a->path_length == b->path_length &&
         (!a->path_length || !memcmp(a->path, b->path, a->path_length)) &&
         (a->kind != SG_EFFECT_COMMAND_HELPER_KEY ||
          (a->peer_policy == b->peer_policy &&
           a->helper_key_argument == b->helper_key_argument &&
           equal_operand_bytes(
               (sg_effect_operand_bytes_t){a->argument_marker,
                                           a->argument_marker_length},
               (sg_effect_operand_bytes_t){b->argument_marker,
                                           b->argument_marker_length}))) &&
         (a->kind == SG_EFFECT_COMMAND ||
          (a->kind == SG_EFFECT_BACKGROUND_OPEN_IN_SCOPE
               ? scope_path_match(a) == scope_path_match(b) &&
                     a->path_open_modes == b->path_open_modes &&
                     a->setup_path_at_open_cwd == b->setup_path_at_open_cwd
           : auxiliary_route_binding_kind(a->kind)
               ? a->auxiliary_descriptor == b->auxiliary_descriptor &&
                     a->auxiliary_open_modes == b->auxiliary_open_modes &&
                     a->scope_path_at_command_cwd ==
                         b->scope_path_at_command_cwd
           : route_binding_kind(a->kind)
               ? (!launch_output_binding_kind(a->kind) ||
                  a->output_descriptor == b->output_descriptor)
               : (a->kind != SG_EFFECT_BACKGROUND_DECLARED_FILE_TAIL_IN_SCOPE ||
                  (scope_path_match(a) == scope_path_match(b) &&
                   a->scope_path_at_command_cwd ==
                       b->scope_path_at_command_cwd)) &&
                     equal_operand_model(a->operand_model, b->operand_model)));
}

typedef struct {
  const sg_effect_clause_t *selector;
  const sg_effect_clause_t *reader;
  fact_truth_t conflict;
  uint32_t first, second;
  uint8_t captures;
} background_output_memo_t;

typedef struct {
  route_keys_t keys;
  uint8_t possible_owner[SHELL_DEP_MAX_NODES];
  uint8_t certain_owner[SHELL_DEP_MAX_NODES];
} background_paths_t;

static SHELL_NONNULL(1) void background_open_unproved(
    background_output_memo_t *memo, uint32_t owner, uint32_t other);

/* Writers populate the arena first. A read can look up its key without
 * inserting or retaining readers. A finite alternative names a known
 * key but only possibly uses it; preserve that distinction in the same
 * index. Once different possible owners share a key its possible overlap
 * is already recorded, so one witness of each confidence suffices. */
static SHELL_NONNULL(5, 6) fact_truth_t
    background_record_graded_key(document_key_view_t view, uint32_t owner,
                                 bool read, bool certain,
                                 background_paths_t *paths,
                                 background_output_memo_t *memo) {
  if (view.length == FILE_KEY_UNKNOWN || view.parent)
    return FACT_UNKNOWN;
  uint8_t before = paths->keys.count;
  uint8_t label =
      read ? route_key_lookup(&paths->keys, view.path, (uint16_t)view.length)
           : route_key_label(&paths->keys, view.path, (uint16_t)view.length);
  if (!label)
    return read ? FACT_NO : FACT_UNKNOWN;
  if (label > before) {
    paths->possible_owner[label - 1u] = (uint8_t)owner;
    paths->certain_owner[label - 1u] =
        certain ? (uint8_t)owner : SHELL_FLOW_NO_OWNER;
    return FACT_NO;
  }
  uint8_t certain_owner = paths->certain_owner[label - 1u];
  if (certain && certain_owner != SHELL_FLOW_NO_OWNER &&
      certain_owner != owner) {
    memo->first = certain_owner;
    memo->second = owner;
    memo->conflict = FACT_YES;
    return FACT_YES;
  }
  uint8_t earlier = paths->possible_owner[label - 1u];
  if (earlier != owner)
    background_open_unproved(memo, owner, earlier);
  else if (certain_owner != SHELL_FLOW_NO_OWNER && certain_owner != owner)
    background_open_unproved(memo, owner, certain_owner);
  if (!read && certain)
    paths->certain_owner[label - 1u] = (uint8_t)owner;
  return FACT_NO;
}

static SHELL_NONNULL(4, 5) fact_truth_t
    background_record_key(document_key_view_t view, uint32_t owner, bool read,
                          background_paths_t *paths,
                          background_output_memo_t *memo) {
  return background_record_graded_key(view, owner, read, true, paths, memo);
}

static SHELL_NONNULL(1, 2, 5, 6) fact_truth_t
    background_record_path(const shell_dep_graph_t *graph,
                           const shell_dep_doc_t *doc, uint32_t owner,
                           bool read, background_paths_t *paths,
                           background_output_memo_t *memo) {
  effect_file_key_t scratch;
  scratch.length = FILE_KEY_UNREAD;
  resolve_file_key(graph, doc, &scratch);
  return background_record_key(
      (document_key_view_t){scratch.bytes, scratch.length,
                            scratch.has_parent_component},
      owner, read, paths, memo);
}

/* YES initializes a nonempty tail borrowing argv. NO excludes the owner;
 * UNKNOWN keeps it as a possible owner with an unproved output set. */
static SHELL_NONNULL(1, 2, 3, 4, 5, 6, 7) fact_truth_t select_file_tail(
    const shell_dep_node_t *node, const sg_effect_clause_t *selector,
    operand_storage_t *storage, command_subject_index_t *subjects,
    unsigned char argv[EFFECT_ARGV_CAPACITY], path_tail_t *tail,
    sg_error_t *error, size_t *field_start) {
  const sg_effect_operand_model_t *model = selector->operand_model;
  effect_argv_cursor_t cursor = {0};
  effect_argv_scope_t scope =
      frame_modeled_argv(node, model, storage, subjects, argv, &cursor);
  if (scope == EFFECT_ARGV_OUTSIDE)
    return FACT_NO;
  if (scope != EFFECT_ARGV_EXACT)
    return FACT_UNKNOWN;
  fact_truth_t shape = framed_command_test(node, model->shape_policy, argv,
                                           cursor.used, subjects, error);
  if (*error != SG_OK)
    return FACT_UNKNOWN;
  fact_truth_t selected =
      selector->owner_policy == model->shape_policy
          ? shape
          : framed_command_test(node, selector->owner_policy, argv, cursor.used,
                                subjects, error);
  if (selected == FACT_NO)
    return FACT_NO;
  shell_netstring_view_t field;
  if (*error != SG_OK || selected != FACT_YES || shape != FACT_YES)
    return FACT_UNKNOWN;
  if (helper_workspace_selector_kind(selector->kind)) {
    shell_netstring_view_t head;
    bool known =
        model->helper_window_marker.length
            ? option_window_tail(model, argv, &cursor, &head,
                                 model->helper_window_marker, NULL) == FACT_YES
            : framed_modeled_tail(model, argv, &cursor, &head, NULL);
    if (!known || !head.payload_length)
      return FACT_UNKNOWN;
    size_t length = cursor.used - (size_t)(head.record - argv);
    if (match_effect_argv(selector->peer_policy, head.record, length, error) !=
        FACT_YES)
      return FACT_UNKNOWN;
    if (helper_workspace_executable_kind(selector->kind)) {
      /* Only argv[0] is the request. The rest of the admitted suffix
       * constrains the helper grammar but supplies no competing path. */
      path_tail_init(tail, &head, head.record_length);
      return FACT_YES;
    }
    if (locate_helper_field(model, &head, length,
                            selector->helper_path_argument, &field, NULL,
                            false) != FACT_YES)
      return FACT_UNKNOWN;
    path_tail_init(tail, &field, cursor.used - (size_t)(field.record - argv));
    tail->prefix = model->helper_path_prefix;
    tail->absolute_only = !model->helper_file_relative_to_invocation;
    return FACT_YES;
  }
  size_t index = operand_slot_for_width(model, cursor.fields);
  bool known = model->path_window_marker.length
                   ? option_window_tail(model, argv, &cursor, &field,
                                        model->path_window_marker,
                                        field_start ? &index : NULL) == FACT_YES
                   : framed_modeled_tail(model, argv, &cursor, &field, NULL);
  if (!known)
    return FACT_UNKNOWN;
  if (field_start)
    *field_start = index;
  path_tail_init(tail, &field, cursor.used - (size_t)(field.record - argv));
  return FACT_YES;
}

static SHELL_NONNULL(1) void background_open_unproved(
    background_output_memo_t *memo, uint32_t owner, uint32_t other) {
  if (memo->conflict == FACT_NO) {
    memo->first = other;
    memo->second = owner;
    memo->conflict = FACT_UNKNOWN;
  }
}

typedef struct {
  uint32_t first, second;
  uint32_t unknown, next_unknown;
} background_writers_t;

static SHELL_NONNULL(1, 2) void background_remember_owner(uint32_t *first,
                                                          uint32_t *second,
                                                          uint32_t owner) {
  if (*first == UINT32_MAX)
    *first = owner;
  else if (*first != owner && *second == UINT32_MAX)
    *second = owner;
}

static SHELL_NONNULL(1) void background_project_writer(
    background_writers_t *projected, uint32_t owner, bool unresolved) {
  background_remember_owner(&projected->first, &projected->second, owner);
  if (unresolved)
    background_remember_owner(&projected->unknown, &projected->next_unknown,
                              owner);
}

/* A pathname request may carry a bounded CWD cover. Compare
 * scope and identity within each lane, then record only common identities
 * as certain. Different known keys need not make a disjoint pair unknown. */
typedef struct {
  const sg_effect_clause_t *selector[2];
  sg_effect_clause_t lexical[2];
  char root[2][SG_EFFECT_MAX_PATH + 1u];
  sg_effect_operand_bytes_t relative_cwd[2];
  sg_effect_operand_bytes_t relative_roots[EFFECT_PATH_ROOT_LIMIT];
  size_t relative_root_count;
  bool outside;
} background_path_scope_t;

/* Prepare a scope once for all fields with the same represented CWD.
 * Offsets are borrowed from the launch for an operand, or from the
 * original open for an observation; later launches do not rebase opens. */
static SHELL_NONNULL(1, 2, 7) void background_path_scope(
    const shell_dep_graph_t *graph, const sg_effect_clause_t *selector,
    bool relative, bool cwd_absolute, uint32_t offset, uint16_t alternate,
    background_path_scope_t *scope) {
  sg_effect_path_match_t mode = scope_path_match(selector);
  scope->relative_root_count =
      relative && selector->path && lexical_tree_union_mode(mode)
          ? read_framed_path_roots(selector->path, selector->path_length,
                                   scope->relative_roots)
          : 0;
  scope->outside = mode == SG_EFFECT_PATH_OUTSIDE_TREES;
  unsigned lanes = 1u + !!alternate;
  for (unsigned lane = 0; lane < lanes; ++lane) {
    scope->selector[lane] = selector;
    scope->relative_cwd[lane] = (sg_effect_operand_bytes_t){0};
    if (!relative)
      continue;
    if (!alternate && !cwd_absolute) {
      scope->selector[lane] = NULL;
      continue;
    }
    const char *path = graph->cwd_buf.data + (lane ? alternate - 1u : offset);
    size_t length = strlen(path);
    if (scope->relative_root_count) {
      if (valid_path_components(path, length, true))
        scope->relative_cwd[lane] = (sg_effect_operand_bytes_t){path, length};
      continue;
    }
    scope->selector[lane] =
        relative_open_selector((sg_effect_operand_bytes_t){path, length},
                               selector, scope->root[lane],
                               &scope->lexical[lane])
            ? &scope->lexical[lane]
            : NULL;
  }
}

/* NULL scope keeps all paths admitted by the role. A present scope
 * with a NULL lane selector denotes an unresolved root on that lane. */
static SHELL_NONNULL(1, 6, 7, 8, 9) bool background_record_covered_document(
    const shell_dep_graph_t *graph, uint16_t alternate,
    const background_path_scope_t *scope, uint32_t owner, bool read,
    shell_dep_doc_t *doc, background_paths_t *paths,
    background_output_memo_t *memo, bool *unresolved) {
  unsigned lanes = 1u + !!alternate;
  effect_file_key_t keys[2];
  fact_truth_t members[2];
  for (unsigned lane = 0; lane < lanes; ++lane) {
    if (alternate) {
      doc->cwd_known = doc->cwd_absolute = true;
      doc->cwd_alternate = 0;
      if (lane)
        doc->cwd_offset = alternate - 1u;
    }
    effect_file_key_t *key = &keys[lane];
    key->length = FILE_KEY_UNREAD;
    resolve_file_key(graph, doc, key);
    members[lane] = !scope ? FACT_YES
                    : scope->relative_root_count
                        ? relative_root_union_test(
                              (document_key_view_t){key->bytes, key->length,
                                                    key->has_parent_component},
                              scope->relative_cwd[lane], scope->relative_roots,
                              scope->relative_root_count, scope->outside)
                    : scope->selector[lane]
                        ? test_file_identity(key->bytes, key->length,
                                             key->has_parent_component,
                                             scope->selector[lane])
                        : FACT_UNKNOWN;
  }
  bool certain =
      lanes == 1 ||
      (members[0] == FACT_YES && members[1] == FACT_YES &&
       keys[0].length != FILE_KEY_UNKNOWN && keys[0].length == keys[1].length &&
       !keys[0].has_parent_component && !keys[1].has_parent_component &&
       !memcmp(keys[0].bytes, keys[1].bytes, keys[0].length));
  bool any = false;
  unsigned distinct = certain ? 1u : lanes;
  for (unsigned lane = 0; lane < distinct; ++lane) {
    if (members[lane] == FACT_NO)
      continue;
    any = true;
    const effect_file_key_t *key = &keys[lane];
    fact_truth_t conflict =
        members[lane] == FACT_YES
            ? background_record_graded_key(
                  (document_key_view_t){key->bytes, key->length,
                                        key->has_parent_component},
                  owner, read, certain, paths, memo)
            : FACT_UNKNOWN;
    *unresolved |= conflict == FACT_UNKNOWN;
    if (conflict == FACT_YES)
      break;
  }
  return any;
}

/* Inspect captured setup in directional order: all visible write
 * owners are indexed before reads query them. Edges remain observations
 * of pathname setup, including opens replaced before invocation. */
static SHELL_NONNULL(1, 2, 3, 4, 5, 6, 7, 9) sg_error_t
    background_open_conflict(const shell_dep_graph_t *graph,
                             const shell_flow_owner_set_t *selected,
                             const background_writers_t *writers,
                             const sg_effect_clause_t *scope_selector,
                             background_paths_t *paths, uint32_t *visits,
                             background_output_memo_t *memo, bool read,
                             document_key_context_t *keys,
                             background_writers_t *projected) {
  if (!(read ? graph->input_opens_captured : graph->output_opens_captured)) {
    if (projected) {
      for (uint32_t owner = 0; owner < graph->node_count; ++owner) {
        const shell_dep_cmd_t *cmd = &graph->nodes[owner].cmd;
        if (shell_flow_owner_contains(selected, (uint8_t)owner) &&
            (cmd->has_redirections || cmd->group_depth))
          background_project_writer(projected, owner, true);
      }
      return SG_OK;
    }
    for (uint32_t owner = 0; owner < graph->node_count; ++owner) {
      uint32_t writer =
          owner == writers->first ? writers->second : writers->first;
      if (writer != UINT32_MAX &&
          shell_flow_owner_contains(selected, (uint8_t)owner)) {
        background_open_unproved(memo, owner, writer);
        break;
      }
    }
    return SG_OK;
  }
  if (graph->edge_count > SG_EFFECT_MAX_VISITS - *visits)
    return SG_ERR_TRUNC;
  *visits += graph->edge_count;
  uint16_t seen[SHELL_DEP_MAX_NODES] = {0};
  for (uint32_t i = 0; i < graph->edge_count; ++i) {
    const shell_dep_edge_t *edge = &graph->edges[i];
    uint32_t owner = read ? edge->to : edge->from;
    uint32_t doc = read ? edge->from : edge->to;
    if (edge->type != SHELL_EDGE_FD_OPEN ||
        !shell_flow_owner_contains(selected, (uint8_t)owner) ||
        graph->nodes[doc].type != SHELL_NODE_DOC ||
        graph->nodes[doc].doc.kind != SHELL_DOC_FILE)
      continue;
    uint32_t writer =
        owner == writers->first ? writers->second : writers->first;
    if (writer == UINT32_MAX && !projected)
      continue;
    ++seen[owner];
    uint16_t modes = scope_selector->kind == SG_EFFECT_BACKGROUND_OPEN_IN_SCOPE
                         ? scope_selector->path_open_modes
                         : 0;
    uint8_t open_mode = graph->nodes[doc].doc.path_open_mode;
    if (modes && open_mode != SHELL_DEP_PATH_OPEN_NONE &&
        !(modes & (1u << open_mode)))
      continue;
    const shell_dep_doc_t *request = &graph->nodes[doc].doc;
    fact_truth_t conflict;
    if (request->cwd_alternate &&
        (!modes || open_mode != SHELL_DEP_PATH_OPEN_NONE)) {
      if (*visits > SG_EFFECT_MAX_VISITS - 2u)
        return SG_ERR_TRUNC;
      *visits += 2;
      background_path_scope_t scopes;
      bool scoped =
          scope_selector->path || scope_selector->setup_path_at_open_cwd;
      if (scoped)
        background_path_scope(
            graph, scope_selector, scope_selector->setup_path_at_open_cwd,
            request->cwd_known && request->cwd_absolute, request->cwd_offset,
            request->cwd_alternate, &scopes);
      shell_dep_doc_t scratch = *request;
      bool unresolved = false;
      if (!background_record_covered_document(
              graph, request->cwd_alternate, scoped ? &scopes : NULL, owner,
              read, &scratch, paths, memo, &unresolved))
        continue;
      conflict = memo->conflict == FACT_YES ? FACT_YES
                 : unresolved               ? FACT_UNKNOWN
                                            : FACT_NO;
    } else {
      effect_file_key_t scratch;
      document_key_view_t view =
          retained_document_key(graph, doc, keys, &scratch);
      fact_truth_t scope =
          scope_selector->setup_path_at_open_cwd
              ? test_setup_relative_scope(graph, &graph->nodes[doc].doc, view,
                                          scope_selector)
          : scope_selector->path
              ? test_file_identity(view.path, view.length, view.parent,
                                   scope_selector)
              : FACT_YES;
      if (scope == FACT_NO)
        continue;
      conflict = scope == FACT_UNKNOWN ||
                         (modes && open_mode == SHELL_DEP_PATH_OPEN_NONE)
                     ? FACT_UNKNOWN
                     : background_record_key(view, owner, read, paths, memo);
    }
    if (conflict == FACT_YES)
      return SG_OK;
    if (projected) {
      background_project_writer(projected, owner, conflict == FACT_UNKNOWN);
      continue;
    }
    uint32_t opaque =
        owner == writers->unknown ? writers->next_unknown : writers->unknown;
    if (conflict == FACT_UNKNOWN || (read && opaque != UINT32_MAX))
      background_open_unproved(memo, owner,
                               conflict == FACT_UNKNOWN ? writer : opaque);
  }
  for (uint32_t owner = 0;
       (projected || memo->conflict == FACT_NO) && owner < graph->node_count;
       ++owner) {
    uint32_t writer =
        owner == writers->first ? writers->second : writers->first;
    if ((!projected && writer == UINT32_MAX) ||
        !shell_flow_owner_contains(selected, (uint8_t)owner))
      continue;
    const shell_dep_cmd_t *cmd = &graph->nodes[owner].cmd;
    uint16_t coverage = read ? cmd->status_background_path_reads
                             : cmd->status_background_path_opens;
    if (cmd->group_depth ||
        (cmd->has_redirections && coverage != 1u + seen[owner])) {
      if (projected)
        background_project_writer(projected, owner, true);
      else
        background_open_unproved(memo, owner, writer);
    }
  }
  return SG_OK;
}

/* Project the scope at the invocation, but compare the pathname
 * normalized at its original open. A later cd never rebases a binding. */
static SHELL_NONNULL(1, 2, 3, 4) fact_truth_t
    bound_route_scope(const shell_dep_graph_t *graph,
                      const shell_dep_cmd_t *cmd,
                      const sg_effect_clause_t *selector,
                      const document_key_view_t *view) {
  sg_effect_clause_t lexical;
  if (launch_cwd_file_kind(selector->kind)) {
    if (!launch_cwd_tree(graph, cmd, &lexical))
      return FACT_UNKNOWN;
    selector = &lexical;
  }
  return test_file_identity(view->path, view->length, view->parent, selector);
}

/* Keep the document's lexical view tied to the caller's read scratch.
 * No scope may use an ambiguous route as its one concrete pathname. */
static SHELL_NONNULL(1, 3, 4, 5, 6, 7) fact_truth_t
    bound_route_view(const shell_dep_graph_t *graph, uint8_t owner,
                     const sg_effect_clause_t *selector,
                     command_subject_index_t *subjects, sg_error_t *error,
                     effect_file_key_t *scratch, document_key_view_t *view) {
  const shell_dep_node_t *node = &graph->nodes[owner];
  if (node->type != SHELL_NODE_CMD || node->cmd.kind != SHELL_COMMAND_SIMPLE ||
      !node->cmd.token_count)
    return FACT_NO;
  if (auxiliary_route_binding_kind(selector->kind)) {
    fact_truth_t scope = project_auxiliary_route_binding(
        graph, &node->cmd, selector, subjects->document_keys, scratch, view);
    if (scope == FACT_NO)
      return FACT_NO;
    /* Agreement on lexical scope is not a single keyed identity. */
    if (scope == FACT_YES && (view->length == FILE_KEY_UNKNOWN || view->parent))
      scope = FACT_UNKNOWN;
    fact_truth_t subject =
        memoized_command_test(subjects, node, selector->owner_policy, error);
    return subject < scope ? subject : scope;
  }
  uint16_t file =
      launch_input_binding_kind(selector->kind)
          ? common_launch_input_document(&node->cmd)
          : node->cmd.launch_output_files[selector->output_descriptor - 1u];
  if (file == SHELL_DEP_LAUNCH_FILE_NONE)
    return FACT_NO;
  fact_truth_t subject =
      memoized_command_test(subjects, node, selector->owner_policy, error);
  if (*error != SG_OK || subject == FACT_NO)
    return FACT_NO;
  if (!file)
    return FACT_UNKNOWN;
  *view =
      retained_document_key(graph, file - 1u, subjects->document_keys, scratch);
  fact_truth_t scope = bound_route_scope(graph, &node->cmd, selector, view);
  return subject < scope ? subject : scope;
}

/* Finite binding sets can rule out a collision without treating each
 * alternative pathname as an unconditional role. Use the same writer
 * arena and normal lexical scope for either direction. */
static SHELL_NONNULL(1, 2, 4, 5, 6, 7, 10, 11) fact_truth_t
    background_binding_choices(const shell_dep_graph_t *graph,
                               const sg_effect_clause_t *selector,
                               uint32_t owner,
                               command_subject_index_t *subjects,
                               uint32_t *visits, background_paths_t *paths,
                               background_output_memo_t *memo, uint16_t choices,
                               bool read, bool *unresolved, sg_error_t *error) {
  const shell_dep_node_t *node = &graph->nodes[owner];
  fact_truth_t selected =
      memoized_command_test(subjects, node, selector->owner_policy, error);
  *unresolved = false;
  if (selected == FACT_NO || *error != SG_OK)
    return selected;
  bool any = false;
  for (; choices; choices >>= 8) {
    if (*visits == SG_EFFECT_MAX_VISITS) {
      *error = SG_ERR_TRUNC;
      return FACT_UNKNOWN;
    }
    ++*visits;
    effect_file_key_t scratch;
    document_key_view_t view = retained_document_key(
        graph, (uint8_t)choices - 1u, subjects->document_keys, &scratch);
    fact_truth_t scope = bound_route_scope(graph, &node->cmd, selector, &view);
    if (scope == FACT_NO)
      continue;
    any = true;
    *unresolved |= background_record_graded_key(view, owner, read, false, paths,
                                                memo) == FACT_UNKNOWN;
  }
  return any ? selected : FACT_NO;
}

static SHELL_NONNULL(1, 2, 3, 4, 5, 6, 7) fact_truth_t
    selected_helper_key(const shell_dep_node_t *node,
                        const sg_effect_clause_t *selector,
                        operand_storage_t *storage, sg_error_t *error,
                        command_subject_index_t *subjects,
                        unsigned char argv[EFFECT_ARGV_CAPACITY],
                        sg_effect_operand_bytes_t *key);

/* JOIN_FILE gives the separately admitted helper key a lexical pathname
 * meaning for this role. A wrapper is not a second background owner. */
static SHELL_NONNULL(1, 2, 4, 5, 7, 8, 9, 10) fact_truth_t
    background_helper_key(const shell_dep_graph_t *graph,
                          const sg_effect_clause_t *selector, uint32_t owner,
                          command_subject_index_t *subjects, uint32_t *visits,
                          bool read, background_paths_t *paths,
                          background_output_memo_t *memo, bool *unresolved,
                          sg_error_t *error) {
  operand_storage_t storage;
  unsigned char argv[EFFECT_ARGV_CAPACITY];
  sg_effect_operand_bytes_t key;
  fact_truth_t selected = selected_helper_key(
      &graph->nodes[owner], selector, &storage, error, subjects, argv, &key);
  *unresolved = selected == FACT_UNKNOWN;
  if (selected != FACT_YES)
    return selected;
  bool absolute = key.data[0] == '/';
  if ((!absolute && !relative_helper_key(selector)) ||
      memchr(key.data, 0, key.length)) {
    *unresolved = true;
    return FACT_UNKNOWN;
  }
  const shell_dep_cmd_t *cmd = &graph->nodes[owner].cmd;
  shell_dep_doc_t doc =
      operand_file_document(cmd, key.data, (uint32_t)key.length);
  unsigned lanes = 1u + (!absolute && cmd->cwd_alternate);
  if (*visits > SG_EFFECT_MAX_VISITS - lanes) {
    *error = SG_ERR_TRUNC;
    return FACT_UNKNOWN;
  }
  *visits += lanes;
  if (lanes == 1) {
    *unresolved = background_record_path(graph, &doc, owner, read, paths,
                                         memo) == FACT_UNKNOWN;
  } else {
    background_record_covered_document(graph, cmd->cwd_alternate, NULL, owner,
                                       read, &doc, paths, memo, unresolved);
  }
  return selected;
}

/* Projection is identical for the two declared roles. Only the writer
 * inserts keys; the reader consults the writer arena without growing it. */
static SHELL_NONNULL(1, 2, 4, 5, 6, 8, 9, 10) fact_truth_t
    background_declared_role(const shell_dep_graph_t *graph,
                             const sg_effect_clause_t *selector, uint32_t owner,
                             command_subject_index_t *subjects,
                             uint32_t *visits, background_paths_t *paths,
                             bool read, background_output_memo_t *memo,
                             bool *unresolved, sg_error_t *error) {
  const shell_dep_node_t *node = &graph->nodes[owner];
  if (selector->kind == SG_EFFECT_COMMAND_HELPER_KEY)
    return background_helper_key(graph, selector, owner, subjects, visits, read,
                                 paths, memo, unresolved, error);
  uint16_t choices = read && launch_input_binding_kind(selector->kind)
                         ? whole_launch_stdin_pair(&node->cmd)
                     : !read && launch_output_binding_kind(selector->kind)
                         ? whole_launch_output_pair(
                               &node->cmd, selector->output_descriptor - 1u)
                         : 0;
  if (choices != UINT16_MAX && choices >> 8)
    return background_binding_choices(graph, selector, owner, subjects, visits,
                                      paths, memo, choices, read, unresolved,
                                      error);
  if (route_binding_kind(selector->kind)) {
    effect_file_key_t scratch;
    document_key_view_t view = {.length = FILE_KEY_UNKNOWN};
    fact_truth_t selected = bound_route_view(graph, (uint8_t)owner, selector,
                                             subjects, error, &scratch, &view);
    *unresolved =
        selected == FACT_UNKNOWN ||
        (selected == FACT_YES &&
         background_record_key(view, owner, read, paths, memo) == FACT_UNKNOWN);
    return selected;
  }
  operand_storage_t storage;
  bool scoped =
      selector->kind == SG_EFFECT_BACKGROUND_DECLARED_FILE_TAIL_IN_SCOPE;
  if (selector->kind != SG_EFFECT_COMMAND_FILE_TAIL && !scoped) {
    const shell_dep_doc_t *doc;
    fact_truth_t selected = selected_file_operand(
        graph, (uint8_t)owner, selector, &storage, &doc, error, subjects);
    *unresolved = selected == FACT_UNKNOWN ||
                  (selected == FACT_YES &&
                   background_record_path(graph, doc, owner, read, paths,
                                          memo) == FACT_UNKNOWN);
    return selected;
  }
  unsigned char argv[EFFECT_ARGV_CAPACITY];
  path_tail_t tail;
  fact_truth_t selected = select_file_tail(node, selector, &storage, subjects,
                                           argv, &tail, error, NULL);
  *unresolved = selected == FACT_UNKNOWN;
  if (selected == FACT_YES) {
    const shell_dep_cmd_t *cmd = &node->cmd;
    background_path_scope_t scope;
    if (scoped)
      background_path_scope(graph, selector,
                            selector->scope_path_at_command_cwd,
                            cmd->cwd_known && cmd->cwd_absolute,
                            cmd->cwd_offset, cmd->cwd_alternate, &scope);
    bool any = false;
    shell_dep_doc_t doc;
    fact_truth_t field;
    unsigned lanes = 1u + !!cmd->cwd_alternate;
    while ((field = path_tail_next(&tail, cmd, &doc)) != FACT_NO) {
      if (*visits > SG_EFFECT_MAX_VISITS - lanes) {
        *error = SG_ERR_TRUNC;
        return FACT_UNKNOWN;
      }
      *visits += lanes;
      if (field == FACT_YES) {
        any |= background_record_covered_document(
            graph, cmd->cwd_alternate, scoped ? &scope : NULL, owner, read,
            &doc, paths, memo, unresolved);
        if (memo->conflict == FACT_YES)
          break;
      } else {
        any = *unresolved = true;
      }
    }
    if (!any)
      return FACT_NO;
  }
  return selected;
}

static bool background_simple_invocation(const shell_dep_node_t *node) {
  return node->type == SHELL_NODE_CMD && node->cmd.backgrounded &&
         node->cmd.kind == SHELL_COMMAND_SIMPLE && node->cmd.token_count;
}

/* Given at least one potential writer, compare each represented reader with
 * other owners only. An unresolved writer/read pair can prohibit a proof of
 * independence, but cannot provide a known lexical conflict. */
static SHELL_NONNULL(1, 2, 3, 4, 5, 6) sg_error_t background_declared_reads(
    const shell_dep_graph_t *graph, const sg_effect_clause_t *reader,
    command_subject_index_t *subjects, uint32_t *visits,
    background_paths_t *paths, background_output_memo_t *memo, uint32_t first,
    uint32_t second, uint32_t unknown, uint32_t next_unknown) {
  for (uint32_t owner = 0; owner < graph->node_count; ++owner) {
    if (++*visits > SG_EFFECT_MAX_VISITS)
      return SG_ERR_TRUNC;
    uint32_t writer = owner == first ? second : first;
    if (writer == UINT32_MAX ||
        !background_simple_invocation(&graph->nodes[owner]))
      continue;
    bool unresolved;
    sg_error_t error = SG_OK;
    fact_truth_t selected =
        background_declared_role(graph, reader, owner, subjects, visits, paths,
                                 true, memo, &unresolved, &error);
    if (error != SG_OK || memo->conflict == FACT_YES)
      return error;
    if (selected == FACT_NO)
      continue;
    uint32_t opaque_writer = owner == unknown ? next_unknown : unknown;
    if (unresolved || opaque_writer != UINT32_MAX)
      background_open_unproved(memo, owner,
                               unresolved ? writer : opaque_writer);
  }
  return SG_OK;
}

/* Only a definite reader can witness a definite collision. A possible
 * reader must not discharge independence, even with no visible open. */
static SHELL_NONNULL(1, 2, 3, 4, 5, 6, 7) sg_error_t
    background_captured_reads(const shell_dep_graph_t *graph,
                              const sg_effect_clause_t *reader,
                              command_subject_index_t *subjects,
                              uint32_t *visits, background_paths_t *paths,
                              background_output_memo_t *memo,
                              const background_writers_t *writers) {
  shell_flow_owner_set_t selected = {0};
  sg_error_t error = SG_OK;
  for (uint32_t owner = 0; owner < graph->node_count; ++owner) {
    if (++*visits > SG_EFFECT_MAX_VISITS)
      return SG_ERR_TRUNC;
    uint32_t writer =
        owner == writers->first ? writers->second : writers->first;
    const shell_dep_node_t *node = &graph->nodes[owner];
    if (writer == UINT32_MAX || !background_simple_invocation(node))
      continue;
    fact_truth_t match =
        memoized_command_test(subjects, node, reader->owner_policy, &error);
    if (error != SG_OK)
      return error;
    if (match == FACT_YES)
      shell_flow_owner_insert(&selected, (uint8_t)owner);
    else if (match == FACT_UNKNOWN &&
             (node->cmd.has_redirections || node->cmd.group_depth))
      background_open_unproved(memo, owner, writer);
  }
  return background_open_conflict(graph, &selected, writers, reader, paths,
                                  visits, memo, true, subjects->document_keys,
                                  NULL);
}

/* This is deliberately a represented-scope check. The foreground CFG
 * cannot certify async admission or ordering. Reuse its lexical identity
 * interner without building a conflicting model of background lifetimes. */
static SHELL_NONNULL(1, 2, 5, 6, 7) sg_error_t background_output_conflict(
    const shell_dep_graph_t *graph, const sg_effect_clause_t *selector,
    const sg_effect_clause_t *reader, uint8_t captures,
    command_subject_index_t *subjects, uint32_t *visits,
    background_output_memo_t *memo) {
  if (memo->selector && memo->captures == captures &&
      equal_route_selector(memo->selector, selector) &&
      (memo->reader == reader ||
       (memo->reader && reader && equal_route_selector(memo->reader, reader))))
    return SG_OK;
  background_paths_t paths;
  route_keys_init(&paths.keys);
  bool project_captured_writes = reader && (captures & SG_CAPTURE_OUTPUT_OPENS);
  background_writers_t projected = {UINT32_MAX, UINT32_MAX, UINT32_MAX,
                                    UINT32_MAX};
  bool capture_only = selector->kind == SG_EFFECT_COMMAND ||
                      selector->kind == SG_EFFECT_BACKGROUND_OPEN_IN_SCOPE;
  uint32_t first_owner = UINT32_MAX, second_owner = UINT32_MAX;
  uint32_t first_unknown = UINT32_MAX, second_unknown = UINT32_MAX;
  shell_flow_owner_set_t selected = {0};
  *memo = (background_output_memo_t){
      .selector = selector, .reader = reader, .captures = captures};
  sg_error_t error = SG_OK;
  for (uint32_t owner = 0; owner < graph->node_count; ++owner) {
    if (++*visits > SG_EFFECT_MAX_VISITS)
      return SG_ERR_TRUNC;
    const shell_dep_node_t *node = &graph->nodes[owner];
    if (!background_simple_invocation(node))
      continue;
    fact_truth_t selection;
    bool unresolved;
    if (capture_only) {
      selection =
          memoized_command_test(subjects, node, selector->owner_policy, &error);
      unresolved = selection == FACT_UNKNOWN;
    } else {
      selection =
          background_declared_role(graph, selector, owner, subjects, visits,
                                   &paths, false, memo, &unresolved, &error);
    }
    if (error != SG_OK || memo->conflict == FACT_YES)
      return error;
    if (selection == FACT_NO)
      continue;
    if (captures && selection == FACT_YES)
      shell_flow_owner_insert(&selected, (uint8_t)owner);
    if (project_captured_writes) {
      if (selection == FACT_UNKNOWN &&
          (node->cmd.has_redirections || node->cmd.group_depth))
        background_project_writer(&projected, owner, true);
      continue;
    }
    if (first_owner != UINT32_MAX &&
        (unresolved || first_unknown != UINT32_MAX))
      background_open_unproved(memo, owner,
                               unresolved ? first_owner : first_unknown);
    if (first_owner == UINT32_MAX)
      first_owner = owner;
    else if (second_owner == UINT32_MAX)
      second_owner = owner;
    if (unresolved) {
      if (first_unknown == UINT32_MAX)
        first_unknown = owner;
      else if (second_unknown == UINT32_MAX)
        second_unknown = owner;
    }
  }
  const background_writers_t writers = {first_owner, second_owner,
                                        first_unknown, second_unknown};
  if (project_captured_writes) {
    error = background_open_conflict(graph, &selected, &writers, selector,
                                     &paths, visits, memo, false,
                                     subjects->document_keys, &projected);
    if (error != SG_OK || memo->conflict == FACT_YES ||
        projected.first == UINT32_MAX)
      return error;
    if (projected.second != UINT32_MAX && projected.unknown != UINT32_MAX)
      background_open_unproved(memo, projected.unknown,
                               projected.first == projected.unknown
                                   ? projected.second
                                   : projected.first);
    if (captures & SG_CAPTURE_INPUT_OPENS)
      return background_captured_reads(graph, reader, subjects, visits, &paths,
                                       memo, &projected);
    return background_declared_reads(graph, reader, subjects, visits, &paths,
                                     memo, projected.first, projected.second,
                                     projected.unknown, projected.next_unknown);
  }
  if (reader && first_owner != UINT32_MAX && captures == SG_CAPTURE_INPUT_OPENS)
    return background_captured_reads(graph, reader, subjects, visits, &paths,
                                     memo, &writers);
  if (reader && first_owner != UINT32_MAX)
    return background_declared_reads(graph, reader, subjects, visits, &paths,
                                     memo, first_owner, second_owner,
                                     first_unknown, second_unknown);
  if (captures && second_owner != UINT32_MAX) {
    error = background_open_conflict(graph, &selected, &writers, selector,
                                     &paths, visits, memo, false,
                                     subjects->document_keys, NULL);
    if (error == SG_OK && memo->conflict != FACT_YES &&
        (captures & SG_CAPTURE_INPUT_OPENS))
      error = background_open_conflict(graph, &selected, &writers, selector,
                                       &paths, visits, memo, true,
                                       subjects->document_keys, NULL);
    return error;
  }
  return SG_OK;
}

/* NULL means the query has no optional role; compare the contents of
 * copied clauses when both queries declare one. */
static bool equal_optional_route_selector(const sg_effect_clause_t *a,
                                          const sg_effect_clause_t *b) {
  return a == b || (a && b && equal_route_selector(a, b));
}

/* Route queries taking the DAG fast path borrow the shared point order. */
static SHELL_NONNULL(1) const shell_flow_order_t *cached_flow_order(
    const flow_schedule_cache_t *cache) {
  return cache->ready && cache->value.acyclic ? &cache->value.order : NULL;
}

typedef struct {
  route_label_memo_t memo;
  const sg_effect_clause_t *selector;
  uint8_t selected_labels, unresolved_owner, ambiguous_owner, completion_mask;
  uint16_t only_occurrence; /* NO_POINT unless exactly one is selected. */
} route_label_index_t;

static inline SHELL_NONNULL(1, 2, 3) void record_cold_route_proof(
    const shell_flow_graph_t *flow, const shell_flow_point_set_t *reached,
    flow_schedule_cache_t *schedule) {
  if (!schedule->ready &&
      ++schedule->cold_route_misses == ROUTE_LABEL_ORDER_AFTER_MISSES)
    ensure_flow_schedule(flow, reached, schedule);
}

/* Labels are assigned by first occurrence, so their equality pattern is
 * sufficient. Different questions about the same labels are independent. */
static SHELL_NONNULL(1, 2, 3, 4) uint16_t
    memoized_route_budget(const shell_flow_graph_t *flow,
                          const shell_flow_point_set_t *reached,
                          route_label_index_t *index,
                          flow_schedule_cache_t *schedule,
                          route_query_t query) {
  route_label_memo_t *memo = &index->memo;
  uint16_t bit = (uint16_t)(1u << query);
  if (!(memo->known & bit)) {
    if (query == ROUTE_LABEL_DISTINCT_TWO)
      record_cold_route_proof(flow, reached, schedule);
    uint16_t witness;
    if (query == ROUTE_LABEL_DISTINCT) {
      if (cached_flow_order(schedule))
        witness = shell_flow_label_conflict_ordered(
            flow, &schedule->value.order, memo->labels);
      else if (schedule->ready)
        witness = shell_flow_label_conflict_components(
            flow, &schedule->value.components, SHELL_FLOW_ENTRY_ID,
            memo->labels);
      else
        witness =
            shell_flow_label_conflict(flow, SHELL_FLOW_ENTRY_ID, memo->labels);
    } else if (query == ROUTE_LABEL_DISTINCT_THREE) {
      ensure_flow_schedule(flow, reached, schedule);
      witness = shell_flow_label_fourth_distinct(
          flow, &schedule->value, SHELL_FLOW_ENTRY_ID, memo->labels);
    } else if (cached_flow_order(schedule))
      witness = shell_flow_label_third_distinct_ordered(
          flow, &schedule->value.order, memo->labels);
    else if (schedule->ready)
      witness = shell_flow_label_third_distinct_components(
          flow, &schedule->value.components, SHELL_FLOW_ENTRY_ID, memo->labels);
    else
      witness = shell_flow_label_third_distinct(flow, SHELL_FLOW_ENTRY_ID,
                                                memo->labels);
    memo->witness[query] = witness;
    memo->known |= bit;
  }
  return memo->witness[query];
}

/* Revisiting one point on a graph walk is equivalent to belonging to a
 * cyclic component. This fact depends on topology, not the policy selector
 * or the retry limit. Before promotion remember it across selector changes. */
static SHELL_NONNULL(1, 2, 3) bool route_point_can_repeat(
    const shell_flow_graph_t *flow, const shell_flow_point_set_t *reached,
    flow_schedule_cache_t *schedule, uint16_t at) {
  if (!schedule->ready) {
    for (unsigned i = 0; i < schedule->singleton_count; ++i)
      if (schedule->singleton_point[i] == at)
        return (schedule->singleton_cyclic & (1u << i)) != 0;
    record_cold_route_proof(flow, reached, schedule);
    if (!schedule->ready) {
      bool cyclic = shell_flow_reaches_after_edge(flow, at, at);
      unsigned i = schedule->singleton_count++;
      schedule->singleton_point[i] = at;
      schedule->singleton_cyclic |= (uint8_t)((unsigned)cyclic << i);
      return cyclic;
    }
  }
  if (schedule->value.acyclic)
    return false;
  const shell_flow_components_t *components = &schedule->value.components;
  return shell_flow_component_is_cyclic(components, components->component[at]);
}

static SHELL_NONNULL(1, 2, 3, 4) uint16_t
    memoized_route_repeat(const shell_flow_graph_t *flow,
                          const shell_flow_point_set_t *reached,
                          route_label_index_t *index,
                          flow_schedule_cache_t *schedule,
                          route_query_t query) {
  const uint16_t bit = (uint16_t)(1u << query);
  uint8_t limit = (uint8_t)(query - ROUTE_LABEL_REPEAT + 1u);
  route_label_memo_t *memo = &index->memo;
  if (memo->proved_attempt_limit && limit >= memo->proved_attempt_limit)
    return SHELL_FLOW_NO_POINT;
  if (!(memo->known & bit)) {
    if (index->only_occurrence != SHELL_FLOW_NO_POINT) {
      uint16_t at = index->only_occurrence;
      memo->witness[query] = route_point_can_repeat(flow, reached, schedule, at)
                                 ? at
                                 : SHELL_FLOW_NO_POINT;
    } else {
      ensure_flow_schedule(flow, reached, schedule);
      memo->witness[query] = shell_flow_label_attempt_limit(
          flow, &schedule->value, memo->labels, limit);
    }
    memo->known |= bit;
    if (memo->witness[query] == SHELL_FLOW_NO_POINT)
      memo->proved_attempt_limit = limit;
  }
  return memo->witness[query];
}

/* A budget witness can be an original open edge or an invocation owner.
 * The tagged form is private to the mixed budget, never an edge index. */
enum { OPEN_STREAM_INVOKE = 1u << 15 };
_Static_assert(SHELL_DEP_MAX_EDGES < OPEN_STREAM_INVOKE &&
                   SHELL_DEP_MAX_NODES < OPEN_STREAM_INVOKE - 1u,
               "open stream witness tags");

typedef struct {
  uint16_t offsets[SHELL_FLOW_MAX_POINTS + 1u];
  uint16_t edges[SHELL_DEP_MAX_NODES];
  uint8_t labels[SHELL_DEP_MAX_NODES];
  uint16_t count, unproved, only_setup;
  bool any_attempt_key;
  route_keys_t keys;
} open_route_stream_t;

/* Setup streams contain only the original pathname edge, with the
 * document on the source side for an input binding. */
static inline SHELL_NONNULL(1, 2) uint32_t
    setup_edge_owner(const shell_dep_graph_t *graph,
                     const shell_dep_edge_t *edge) {
  return graph->nodes[edge->from].type == SHELL_NODE_DOC ? edge->to
                                                         : edge->from;
}

/* A selected invocation may offer one operand or a complete suffix. All
 * consume the same scope and label interner as setup opens. An unknown
 * identity is not evidence that the path is outside the scope. */
static SHELL_NONNULL(1, 3, 4) uint8_t
    open_operand_label(const sg_effect_clause_t *scope, document_key_view_t key,
                       route_keys_t *keys, uint8_t *fixed, bool exact,
                       bool modeled) {
  fact_truth_t match =
      scope->path ? test_file_identity(key.path, key.length, key.parent, scope)
                  : FACT_YES;
  if (match == FACT_NO)
    return 0;
  if (modeled && exact) {
    /* A possible matching argument can compete for this fixed key,
     * without implying that the actual argument resolves to it. */
    if (!*fixed)
      *fixed = route_key_label(keys, scope->path, (uint16_t)scope->path_length);
    return *fixed ? *fixed : ROUTE_KEY_UNRESOLVED;
  }
  if (!modeled || match != FACT_YES || key.length == FILE_KEY_UNKNOWN ||
      key.parent)
    return ROUTE_KEY_UNRESOLVED;
  uint8_t label = route_key_label(keys, key.path, (uint16_t)key.length);
  return label ? label : ROUTE_KEY_UNRESOLVED;
}

typedef enum {
  OPEN_STREAM_PER_KEY,
  OPEN_STREAM_TOTAL,
  OPEN_STREAM_PROVED_TOTAL,
  OPEN_STREAM_PROVED_PER_KEY,
  OPEN_STREAM_VERIFY_BINDINGS,
} open_stream_mode_t;

static SHELL_NONNULL(1, 3, 4, 5, 6) uint16_t
    possible_binding_keys(const shell_dep_graph_t *graph, uint8_t owner,
                          const sg_effect_clause_t *selector,
                          route_keys_t *keys, command_subject_index_t *subjects,
                          sg_error_t *error, bool create);

static SHELL_NONNULL(1, 2) bool has_retained_binding_choices(
    const shell_dep_node_t *node, const sg_effect_clause_t *selector);

static SHELL_NONNULL(1, 2, 3, 5, 6, 7) uint16_t
    finite_binding_keys(const shell_dep_graph_t *graph,
                        const shell_dep_node_t *node,
                        const sg_effect_clause_t *selector,
                        const sg_effect_clause_t *extra_scope,
                        route_keys_t *keys, command_subject_index_t *subjects,
                        sg_error_t *error, bool create, bool prove_all);

static SHELL_NONNULL(1, 2, 3, 4, 5, 6, 7) uint8_t
    classified_command_key(const shell_dep_graph_t *graph,
                           const shell_dep_node_t *node,
                           const sg_effect_clause_t *selector,
                           route_keys_t *keys, operand_storage_t *storage,
                           sg_error_t *error, command_subject_index_t *subjects,
                           bool create);

static SHELL_NONNULL(1, 2, 3, 4, 5, 6, 7) uint16_t
    possible_command_cover_keys(const shell_dep_graph_t *graph,
                                const shell_dep_node_t *node,
                                const sg_effect_clause_t *selector,
                                route_keys_t *keys, operand_storage_t *storage,
                                sg_error_t *error,
                                command_subject_index_t *subjects, bool create);

static SHELL_NONNULL(1) command_phase_span_t
    command_budget_span(const shell_flow_command_index_t *phases,
                        uint8_t phase) {
  switch (phase) {
  case SG_EFFECT_COMMAND_BUDGET_RAW_SUCCESS:
    return (command_phase_span_t){phases->success, phases->success_count};
  case SG_EFFECT_COMMAND_BUDGET_RAW_FAILURE:
    return (command_phase_span_t){phases->failure, phases->failure_count};
  default:
    return (command_phase_span_t){phases->invocation, phases->invocation_count};
  }
}

/* A FILE node identifies an open occurrence and its one setup owner.
 * This retains one entry for a combined redirect, but separate entries
 * when distinct redirects normalize to the same lexical key. */
static SHELL_NONNULL(1, 4, 5, 6, 7) sg_error_t project_open_route_stream(
    const shell_dep_graph_t *graph, const shell_flow_graph_t *flow,
    const shell_flow_command_index_t *phases, const sg_effect_clause_t *clause,
    setup_open_index_t *opens, command_subject_index_t *subjects,
    open_route_stream_t *stream, const sg_effect_clause_t *operand,
    open_stream_mode_t mode, bool distinct_invocation_paths,
    uint8_t command_phase, const shell_flow_point_set_t *completion_live) {
  bool proof_only =
      mode == OPEN_STREAM_PROVED_TOTAL || mode == OPEN_STREAM_PROVED_PER_KEY;
  bool aggregate =
      mode == OPEN_STREAM_TOTAL || mode == OPEN_STREAM_PROVED_TOTAL;
  stream->count = 0;
  stream->unproved = UINT16_MAX;
  stream->any_attempt_key = false;
  uint8_t captures = open_budget_captures(clause);
  bool input = (captures & SG_CAPTURE_INPUT_OPENS) != 0;
  bool output = (captures & SG_CAPTURE_OUTPUT_OPENS) != 0;
  uint16_t modes = clause->path_open_modes;
  bool cwd_scope = clause->kind == SG_EFFECT_PATHNAME_OPEN_BUDGET_IN_CWD_TREE;
  if (input)
    index_input_opens(graph, phases, opens);
  else if (output)
    index_setup_opens(graph, phases, opens);
  if (captures && (clause->path || cwd_scope))
    prepare_open_scope(opens, clause);
  route_keys_init(&stream->keys);
  bool exact = exact_open_scope(clause);
  bool total_tree_scope = aggregate && (clause->path || cwd_scope) && !exact;
  bool need_open_key = !aggregate || (proof_only && !total_tree_scope);
  uint8_t fixed_label = 0;
  uint8_t seen[SHELL_DEP_MAX_NODES] = {0}, counts[SHELL_DEP_MAX_NODES] = {0};
  uint16_t source_edges[SHELL_DEP_MAX_NODES], cursor[SHELL_DEP_MAX_NODES];
  uint8_t source_labels[SHELL_DEP_MAX_NODES];
  sg_error_t error = SG_OK;
  uint16_t begin = input && !output ? opens->count : 0;
  uint16_t end =
      input || output ? opens->count + (input ? opens->input_count : 0u) : 0;
  shell_flow_owner_set_t live_setup = {0};
  if (proof_only && captures) {
    for (uint16_t j = 0; j < phases->invocation_count; ++j) {
      uint16_t at = phases->invocation[j];
      if (!completion_live || shell_flow_point_contains(completion_live, at))
        shell_flow_owner_insert(&live_setup, flow->points[at].owner);
    }
  } else if (flow && completion_live) {
    for (uint16_t j = 0; j < phases->setup_count; ++j) {
      uint16_t at = phases->setup[j];
      if (shell_flow_point_contains(completion_live, at))
        shell_flow_owner_insert(&live_setup, flow->points[at].owner);
    }
  }
  for (uint16_t slot = begin; slot < end; ++slot) {
    bool read = slot >= opens->count;
    uint16_t i = opens->edges[slot];
    const shell_dep_edge_t *edge = &graph->edges[i];
    uint32_t document = read ? edge->from : edge->to;
    uint32_t owner_id = read ? edge->to : edge->from;
    fact_truth_t phase = (fact_truth_t)opens->phase_truth[slot];
    if (seen[document] ||
        ((proof_only || (completion_live && phase == FACT_YES)) &&
         !shell_flow_owner_contains(&live_setup, (uint8_t)owner_id)))
      continue;
    seen[document] = 1;
    fact_truth_t open_mode = original_open_mode_grade(
        graph->nodes[document].doc.path_open_mode, modes);
    if (open_mode == FACT_NO)
      continue;

    effect_file_key_t key;
    key.length = FILE_KEY_UNREAD;
    effect_file_key_t *selected_key = need_open_key ? &key : NULL;
    fact_truth_t path =
        read
            ? cached_open_document(graph, opens, clause, document, selected_key)
            : setup_open_matches(graph, opens, clause, slot, selected_key);
    if (path == FACT_NO)
      continue;
    fact_truth_t owner = memoized_command_test(
        subjects, &graph->nodes[owner_id], clause->owner_policy, &error);
    if (error != SG_OK)
      return error;
    if (owner == FACT_NO)
      continue;
    if (proof_only) {
      if (owner != FACT_YES || phase != FACT_YES || path != FACT_YES ||
          open_mode != FACT_YES)
        continue;
      /* A proved tree match already establishes a parent-free path on
       * every covered open lane. Totals need one occurrence, not a single
       * identity shared by those lanes. Per-key and unscoped queries
       * still need the ordinary key proof. */
      if (need_open_key) {
        resolve_file_key(graph, &graph->nodes[document].doc, &key);
        if (key.length == FILE_KEY_UNKNOWN || key.has_parent_component)
          continue;
      }
    }
    if (phase != FACT_YES || (!aggregate && !exact && path == FACT_UNKNOWN) ||
        open_mode != FACT_YES) {
      stream->unproved = i;
      return SG_OK;
    }
    uint8_t label;
    if (aggregate) {
      label = 1; /* Count possible membership without interning the path. */
    } else if (exact) {
      /* A possible matching open is an obligation on the rule's one key,
       * not a claim that its actual pathname is known. Intern lazily, once. */
      if (!fixed_label)
        fixed_label = route_key_label(&stream->keys, clause->path,
                                      (uint16_t)clause->path_length);
      label = fixed_label;
    } else {
      resolve_file_key(graph, &graph->nodes[document].doc, &key);
      label =
          key.length == FILE_KEY_UNKNOWN
              ? 0
              : route_key_label(&stream->keys, key.bytes, (uint16_t)key.length);
    }
    if (!label) {
      stream->unproved = i;
      return SG_OK;
    }
    uint16_t packed = stream->count++;
    source_edges[packed] = i;
    source_labels[packed] = label;
    ++counts[owner_id];
  }
  uint16_t open_count = stream->count;
  uint8_t invocation_count[SHELL_DEP_MAX_NODES] = {0};
  uint8_t invocation_start[SHELL_DEP_MAX_NODES];
  command_phase_span_t invocation_points =
      flow ? command_budget_span(phases, command_phase)
           : (command_phase_span_t){NULL, graph->node_count};
  if (operand) {
    bool multiple = operand->kind == SG_EFFECT_COMMAND_FILE_TAIL;
    bool binding = route_binding_kind(operand->kind);
    bool helper = operand->kind == SG_EFFECT_COMMAND_ARGV_TAIL;
    bool command = operand->kind == SG_EFFECT_COMMAND || helper;
    bool aux_slots = operand->kind == SG_EFFECT_AUX_FD_FILE_SLOT;
    bool key_subject = command_byte_key_kind(operand->kind);
    operand_storage_t storage;
    uint16_t fields = 0;
    for (uint16_t j = 0; j < invocation_points.count; ++j) {
      uint8_t owner = (uint8_t)j;
      if (flow) {
        uint16_t at = invocation_points.points[j];
        if (completion_live && !shell_flow_point_contains(completion_live, at))
          continue;
        owner = flow->points[at].owner;
      }
      const shell_dep_node_t *node = &graph->nodes[owner];
      if (node->type != SHELL_NODE_CMD ||
          node->cmd.kind != SHELL_COMMAND_SIMPLE || !node->cmd.token_count)
        continue;
      if (command || aux_slots || key_subject) {
        uint8_t label = 1, slots = 1, alternate = 0;
        if (key_subject) {
          if (flow && !proof_only &&
              operand->operand_model->route_key_relative_to_invocation &&
              node->cmd.cwd_alternate) {
            uint16_t cover =
                possible_command_cover_keys(graph, node, operand, &stream->keys,
                                            &storage, &error, subjects, true);
            label = (uint8_t)cover;
            if (cover != UINT16_MAX)
              alternate = (uint8_t)(cover >> 8);
          } else {
            label = classified_command_key(graph, node, operand, &stream->keys,
                                           &storage, &error, subjects, true);
          }
          if (error != SG_OK)
            return error;
          if (!label)
            continue;
          if (label == ROUTE_KEY_UNRESOLVED) {
            if (proof_only)
              continue;
            if (mode == OPEN_STREAM_VERIFY_BINDINGS) {
              stream->unproved = OPEN_STREAM_INVOKE | owner;
              return SG_OK;
            }
            label = SHELL_FLOW_ANY_ATTEMPT_KEY;
            stream->any_attempt_key = true;
          }
          if (alternate)
            slots = 2;
        } else {
          fact_truth_t subject =
              helper ? selected_wrapper_subject(node, operand, &storage,
                                                subjects, &error)
              : direct_operand_owner(&node->cmd)
                  ? memoized_command_test(subjects, node, operand->owner_policy,
                                          &error)
                  : FACT_UNKNOWN;
          if (error != SG_OK)
            return error;
          if (subject == FACT_NO || (proof_only && subject != FACT_YES))
            continue;
          if (aux_slots) {
            launch_file_slot_span_t span = launch_file_slot_span(
                graph, &node->cmd, operand, subjects->document_keys);
            slots = proof_only ? span.lower : span.upper;
          }
        }
        if (!slots)
          continue;
        if (!flow || slots > SHELL_DEP_MAX_NODES - stream->count) {
          stream->unproved = OPEN_STREAM_INVOKE | owner;
          return SG_OK;
        }
        invocation_start[owner] = (uint8_t)stream->count;
        memset(source_labels + stream->count, label, slots);
        if (alternate)
          source_labels[stream->count + 1u] = alternate;
        stream->count += slots;
        invocation_count[owner] = slots;
        continue;
      }
      bool verify_bindings = binding && mode == OPEN_STREAM_VERIFY_BINDINGS;
      sg_effect_clause_t budget_cwd;
      char relative_root[SG_EFFECT_MAX_PATH + 1u];
      const sg_effect_clause_t *scope = clause;
      if (cwd_scope)
        scope = relative_open_selector(command_cwd_bytes(graph, &node->cmd),
                                       clause, relative_root, &budget_cwd)
                    ? &budget_cwd
                    : NULL;
      const sg_effect_clause_t *budget_scope =
          binding && flow && !verify_bindings &&
                  has_retained_binding_choices(node, operand)
              ? scope
              : NULL;
      if (verify_bindings || budget_scope) {
        /* Project both scopes before charging a binding. Per-key queries
         * retain each candidate; aggregate queries retain one possible use. */
        uint16_t labels =
            verify_bindings
                ? possible_binding_keys(graph, owner, operand, &stream->keys,
                                        subjects, &error, true)
                : finite_binding_keys(graph, node, operand, budget_scope,
                                      &stream->keys, subjects, &error, true,
                                      proof_only);
        if (error != SG_OK)
          return error;
        if (!labels || (proof_only && labels == UINT16_MAX))
          continue;
        if (aggregate)
          labels = 1; /* A possible binding contributes at most one use. */
        uint8_t count = (labels >> 8) ? 2 : 1;
        if (!flow || labels == UINT16_MAX ||
            count > SHELL_DEP_MAX_NODES - stream->count) {
          stream->unproved = OPEN_STREAM_INVOKE | owner;
          return SG_OK;
        }
        invocation_start[owner] = (uint8_t)stream->count;
        invocation_count[owner] = count;
        source_labels[stream->count++] = (uint8_t)labels;
        if (count == 2)
          source_labels[stream->count++] = (uint8_t)(labels >> 8);
        continue;
      }
      path_tail_t tail;
      unsigned char argv[EFFECT_ARGV_CAPACITY];
      const shell_dep_doc_t *doc = NULL;
      effect_file_key_t scratch;
      document_key_view_t view = {.path = scratch.bytes,
                                  .length = FILE_KEY_UNKNOWN};
      fact_truth_t match =
          multiple  ? select_file_tail(node, operand, &storage, subjects, argv,
                                       &tail, &error, NULL)
          : binding ? bound_route_view(graph, owner, operand, subjects, &error,
                                       &scratch, &view)
                    : selected_file_operand(graph, owner, operand, &storage,
                                            &doc, &error, subjects);
      if (error != SG_OK)
        return error;
      if (match == FACT_NO || (proof_only && match != FACT_YES))
        continue;
      invocation_start[owner] = (uint8_t)stream->count;
      if (multiple && match != FACT_YES) {
        stream->unproved = OPEN_STREAM_INVOKE | owner;
        return SG_OK; /* An unresolved suffix can contain several attempts. */
      }
      uint64_t invocation_keys[ROUTE_KEY_PLANES] = {0};
      for (;;) {
        shell_dep_doc_t field;
        if (multiple) {
          match = path_tail_next(&tail, &node->cmd, &field);
          if (match == FACT_NO)
            break;
          if (++fields > SHELL_DEP_MAX_NODES) {
            stream->unproved = OPEN_STREAM_INVOKE | owner;
            return SG_OK;
          }
          doc = &field;
        }
        bool covered_cwd_total = flow && aggregate && cwd_scope && !binding &&
                                 !distinct_invocation_paths &&
                                 node->cmd.cwd_alternate;
        fact_truth_t covered_path = FACT_UNKNOWN;
        if (covered_cwd_total) {
          if (match == FACT_YES) {
            shell_dep_doc_t projected = *doc;
            projected.cwd_offset = node->cmd.cwd_offset;
            projected.cwd_alternate = node->cmd.cwd_alternate;
            covered_path = test_file_cwd_cover(graph, &projected, clause, true);
          }
        } else if (!binding && (!aggregate || proof_only || clause->path ||
                                cwd_scope || distinct_invocation_paths)) {
          scratch.length = FILE_KEY_UNREAD;
          resolve_file_key(graph, match == FACT_YES ? doc : NULL, &scratch);
          view = (document_key_view_t){scratch.bytes, scratch.length,
                                       scratch.has_parent_component};
        } else if (match != FACT_YES) {
          view.length = FILE_KEY_UNKNOWN;
        }
        uint8_t label;
        if (covered_cwd_total) {
          /* A declared target follows its own invocation directory. A
           * total charges one field even if the two lexical keys differ. */
          label =
              proof_only ? covered_path == FACT_YES : covered_path != FACT_NO;
        } else if (proof_only) {
          if (view.length == FILE_KEY_UNKNOWN || view.parent ||
              (cwd_scope && !scope) ||
              (scope && scope->path &&
               test_file_identity(view.path, view.length, view.parent, scope) !=
                   FACT_YES)) {
            if (!multiple)
              break;
            continue;
          }
          label = aggregate ? 1
                            : route_key_label(&stream->keys, view.path,
                                              (uint16_t)view.length);
          if (!label)
            label = ROUTE_KEY_UNRESOLVED;
        } else if (aggregate && flow) {
          label = !scope || !scope->path ||
                  test_file_identity(view.path, view.length, view.parent,
                                     scope) != FACT_NO;
        } else {
          label = scope ? open_operand_label(scope, view, &stream->keys,
                                             &fixed_label, exact, flow != NULL)
                        : ROUTE_KEY_UNRESOLVED;
        }
        if (label) {
          if (label == ROUTE_KEY_UNRESOLVED) {
            stream->unproved = OPEN_STREAM_INVOKE | owner;
            return SG_OK;
          }
          if (distinct_invocation_paths && view.length != FILE_KEY_UNKNOWN &&
              !view.parent) {
            uint8_t key = route_key_label(&stream->keys, view.path,
                                          (uint16_t)view.length);
            if (key) {
              unsigned plane = (key - 1u) / 64u;
              uint64_t bit = shell_flow_label_bit(key, 1u + 64u * plane);
              if (invocation_keys[plane] & bit)
                continue;
              invocation_keys[plane] |= bit;
            } else if (proof_only) {
              /* Counting an uninterned duplicate could overstate the lower
               * bound. Keep only the certifiable part of this invocation. */
              continue;
            }
          }
          if (stream->count == SHELL_DEP_MAX_NODES) {
            stream->unproved = OPEN_STREAM_INVOKE | owner;
            return SG_OK;
          }
          source_labels[stream->count++] = label;
          ++invocation_count[owner];
        }
        if (!multiple)
          break;
      }
    }
  }
  if (!flow || !stream->count)
    return SG_OK;
  /* Setup and invocation censuses are already in point order. Preserve
   * every concrete setup and argument attempt in its original phase.
   * Suffix observations share the graph's bounded policy work space. */
  uint16_t next = 0, setup = 0, proof_setup = 0, invoke = 0;
  stream->only_setup = SHELL_FLOW_NO_POINT;
  for (uint16_t at = 0; at < flow->point_count; ++at) {
    stream->offsets[at] = next;
    if (!proof_only && setup < phases->setup_count &&
        phases->setup[setup] == at) {
      uint8_t owner = flow->points[at].owner;
      cursor[owner] = next;
      if (counts[owner]) {
        stream->only_setup = next ? SHELL_FLOW_NO_POINT : at;
        next += counts[owner];
      }
      ++setup;
    }
    /* Proof-only opens are known when setup has completed and the
     * invocation starts, independently of any selected raw return. */
    if (proof_only && captures && proof_setup < phases->invocation_count &&
        phases->invocation[proof_setup] == at) {
      uint8_t owner = flow->points[at].owner;
      if (counts[owner]) {
        cursor[owner] = next;
        stream->only_setup = next ? SHELL_FLOW_NO_POINT : at;
        next += counts[owner];
      }
      ++proof_setup;
    }
    if (operand && invoke < invocation_points.count &&
        invocation_points.points[invoke] == at) {
      uint8_t owner = flow->points[at].owner;
      if (invocation_count[owner]) {
        if (next == stream->offsets[at])
          stream->only_setup = next ? SHELL_FLOW_NO_POINT : at;
        for (uint8_t k = 0; k < invocation_count[owner]; ++k) {
          stream->edges[next] = OPEN_STREAM_INVOKE | owner;
          stream->labels[next++] = source_labels[invocation_start[owner] + k];
        }
      }
      ++invoke;
    }
  }
  stream->offsets[flow->point_count] = next;
  for (uint16_t j = 0; j < open_count; ++j) {
    uint16_t i = source_edges[j];
    uint16_t slot = cursor[setup_edge_owner(graph, &graph->edges[i])]++;
    stream->edges[slot] = i;
    stream->labels[slot] = source_labels[j];
  }
  return SG_OK;
}

typedef struct {
  uint8_t tightest_proved, exit_mask;
  union {
    uint8_t known;
    uint8_t total_limit;
  };
  uint16_t conflicts[SHELL_FLOW_MAX_ATTEMPT_LIMIT];
} open_attempt_memo_t;

typedef struct {
  const sg_effect_clause_t *selector, *cleanup, *verifier, *invalidator,
      *operand;
  open_route_stream_t stream;
  open_attempt_memo_t attempts;
  uint8_t distinct_known;
  uint8_t mode, verifier_return_mask, command_budget_phase;
  bool distinct_invocation_paths;
  uint16_t cleanup_witness, verifier_witness;
  bool cleanup_requires_success, verifier_fresh;
  uint16_t distinct_conflicts[3];
} open_route_index_t;

/* Rules that select the same immutable open scope share
 * the occurrences and path interning. A selected completion closure is
 * part of the stream identity: it excludes provably irrelevant attempts
 * before key, multiplicity or borrowed-graph uncertainty is graded. */
static SHELL_NONNULL(1, 4, 5, 6, 7) sg_error_t prepare_open_route_index(
    const shell_dep_graph_t *graph, const shell_flow_graph_t *flow,
    const shell_flow_command_index_t *commands,
    const sg_effect_clause_t *clause, setup_open_index_t *opens,
    command_subject_index_t *subjects, open_route_index_t *memo,
    const sg_effect_clause_t *operand, open_stream_mode_t mode,
    bool distinct_invocation_paths, uint8_t command_phase,
    const shell_flow_point_set_t *completion_live, uint8_t completion_mask) {
  if (memo->selector && memo->mode == mode &&
      memo->distinct_invocation_paths == distinct_invocation_paths &&
      memo->command_budget_phase == command_phase &&
      memo->attempts.exit_mask == completion_mask &&
      same_phase_selector(memo->selector, clause) &&
      equal_optional_route_selector(memo->operand, operand))
    return SG_OK;
  sg_error_t error = project_open_route_stream(
      graph, flow, commands, clause, opens, subjects, &memo->stream, operand,
      mode, distinct_invocation_paths, command_phase, completion_live);
  if (error != SG_OK)
    return error;
  memo->selector = clause;
  memo->operand = operand;
  memo->mode = (uint8_t)mode;
  memo->distinct_invocation_paths = distinct_invocation_paths;
  memo->command_budget_phase = command_phase;
  memo->attempts.tightest_proved = memo->attempts.total_limit = 0;
  memo->attempts.exit_mask = completion_mask;
  memo->distinct_known = 0;
  memo->cleanup = memo->verifier = NULL;
  return SG_OK;
}

static SHELL_NONNULL(1, 2, 3, 4) uint16_t scoped_open_attempt_edge(
    const shell_flow_graph_t *flow, const shell_flow_point_set_t *reached,
    flow_schedule_cache_t *schedule, const open_route_stream_t *stream,
    uint8_t limit, bool total, const shell_flow_point_set_t *completion_live) {
  if (stream->any_attempt_key) {
    ensure_flow_schedule(flow, reached, schedule);
    uint16_t witness = shell_flow_sparse_key_attempt_limit(
        flow, &schedule->value, stream->offsets, stream->labels, limit);
    return witness == SHELL_FLOW_NO_POINT ? UINT16_MAX : stream->edges[witness];
  }
  if (stream->only_setup != SHELL_FLOW_NO_POINT) {
    if (completion_live &&
        !shell_flow_point_contains(completion_live, stream->only_setup))
      return UINT16_MAX;
    if (total || stream->keys.count == 1) {
      if (stream->count > limit)
        return stream->edges[limit];
    } else {
      uint8_t attempts[SHELL_DEP_MAX_NODES + 1u] = {0};
      for (uint16_t i = 0; i < stream->count; ++i)
        if (++attempts[stream->labels[i]] > limit)
          return stream->edges[i];
    }
    return route_point_can_repeat(flow, reached, schedule, stream->only_setup)
               ? stream->edges[0]
               : UINT16_MAX;
  }
  ensure_flow_schedule(flow, reached, schedule);
  uint16_t observation =
      completion_live && (total || stream->keys.count == 1)
          ? shell_flow_sparse_total_attempt_limit_to_completion(
                flow, &schedule->value, stream->offsets, limit, completion_live)
      : total || stream->keys.count == 1
          ? shell_flow_sparse_total_attempt_limit(flow, &schedule->value,
                                                  stream->offsets, limit)
          : shell_flow_sparse_label_attempt_limit(
                flow, &schedule->value, stream->offsets, stream->labels, limit);
  return observation == SHELL_FLOW_NO_POINT ? UINT16_MAX
                                            : stream->edges[observation];
}

static SHELL_NONNULL(1, 2, 3, 4) uint16_t cached_open_attempt_edge(
    const shell_flow_graph_t *flow, const shell_flow_point_set_t *reached,
    flow_schedule_cache_t *schedule, open_route_index_t *memo, uint8_t limit,
    bool total, const shell_flow_point_set_t *completion_live) {
  open_attempt_memo_t *attempts = &memo->attempts;
  if (attempts->tightest_proved && limit >= attempts->tightest_proved)
    return UINT16_MAX;
  uint16_t edge;
  if (total) {
    /* Wide aggregate caps use one memo slot, not a row per numeric cap. */
    if (attempts->total_limit != limit) {
      attempts->conflicts[0] = scoped_open_attempt_edge(
          flow, reached, schedule, &memo->stream, limit, true, completion_live);
      attempts->total_limit = limit;
    }
    edge = attempts->conflicts[0];
  } else {
    unsigned slot = limit - 1u, bit = 1u << slot;
    if (!(attempts->known & bit)) {
      attempts->conflicts[slot] =
          scoped_open_attempt_edge(flow, reached, schedule, &memo->stream,
                                   limit, false, completion_live);
      attempts->known |= (uint8_t)bit;
    }
    edge = attempts->conflicts[slot];
  }
  if (edge == UINT16_MAX)
    attempts->tightest_proved = limit;
  return edge;
}

static SHELL_NONNULL(1, 2, 3, 4) uint16_t
    cached_sparse_distinct_edge(const shell_flow_graph_t *flow,
                                const shell_flow_point_set_t *reached,
                                flow_schedule_cache_t *schedule,
                                open_route_index_t *memo, uint8_t cap) {
  if (memo->stream.keys.count > cap) {
    unsigned slot = cap - 1u, bit = 1u << slot;
    if (!(memo->distinct_known & bit)) {
      ensure_flow_schedule(flow, reached, schedule);
      uint16_t at = shell_flow_sparse_distinct_limit(
          flow, &schedule->value, SHELL_FLOW_ENTRY_ID, memo->stream.offsets,
          memo->stream.labels, cap);
      memo->distinct_conflicts[slot] =
          at == SHELL_FLOW_NO_POINT ? UINT16_MAX : memo->stream.edges[at];
      memo->distinct_known |= (uint8_t)bit;
    }
    return memo->distinct_conflicts[slot];
  }
  return UINT16_MAX;
}

/* Return the selected captured open that crosses the modeled bound.
 * Cache the result by selector and cap, not by the outcome or rule ID. */
static SHELL_NONNULL(1, 2, 5, 6, 7, 8, 9, 10, 11, 12) sg_error_t
    eval_open_budget(const sg_effect_step_t *step,
                     const shell_dep_graph_t *graph,
                     const shell_flow_graph_t *flow,
                     const shell_flow_command_index_t *commands,
                     const shell_flow_point_set_t *reached,
                     setup_open_index_t *opens, open_route_index_t *memo,
                     flow_schedule_cache_t *schedule, uint32_t *visits,
                     sg_effect_result_t *best, int *rank,
                     command_subject_index_t *subjects,
                     const shell_flow_point_set_t *completion_live) {
  bool proof_only =
      step->rule.action == SG_EFFECT_DENY_IF_TOTAL_COMMAND_ATTEMPTS_EXCEED ||
      proved_path_budget_action(step->rule.action) ||
      proved_command_key_budget_action(step->rule.action);
  if (proof_only && !flow)
    return SG_OK;
  uint8_t captures = open_budget_captures(&step->rule.first);
  bool only_operands = !captures;
  if (((captures & SG_CAPTURE_INPUT_OPENS) && !graph->input_opens_captured) ||
      ((captures & SG_CAPTURE_OUTPUT_OPENS) && !graph->output_opens_captured)) {
    if (proof_only)
      return SG_OK;
    consider(best, rank, step, FACT_UNKNOWN, UINT32_MAX, UINT32_MAX, UINT32_MAX,
             UINT32_MAX);
    return SG_OK;
  }
  const sg_effect_clause_t *operand = only_operands ? &step->rule.first
                                      : step->rule.second.kind == SG_EFFECT_NONE
                                          ? NULL
                                          : &step->rule.second;
  unsigned charge = graph->edge_count + (flow ? flow->point_count : 0u);
  if (flow && completion_live)
    charge += flow->point_count + (captures ? commands->setup_count : 0u);
  if (operand) {
    charge +=
        flow ? command_budget_span(commands, step->rule.command_budget_phase)
                   .count
             : graph->node_count;
    if (operand->kind == SG_EFFECT_COMMAND_FILE_TAIL)
      charge += SHELL_DEP_MAX_NODES; /* Max framed suffix fields examined. */
    if (operand->kind == SG_EFFECT_AUX_FD_FILE_SLOT)
      charge +=
          (flow ? commands->invocation_count : graph->node_count) *
          (operand->auxiliary_descriptor ? 1u : SHELL_DEP_LAUNCH_FD_COUNT);
  }
  if (charge > SG_EFFECT_MAX_VISITS - *visits)
    return SG_ERR_TRUNC;
  *visits += charge;
  const sg_effect_clause_t *clause = &step->rule.first;
  bool total = total_budget_action(step->rule.action);
  sg_error_t error = prepare_open_route_index(
      graph, flow, commands, clause, opens, subjects, memo, operand,
      proof_only
          ? (total ? OPEN_STREAM_PROVED_TOTAL : OPEN_STREAM_PROVED_PER_KEY)
          : (total ? OPEN_STREAM_TOTAL : OPEN_STREAM_PER_KEY),
      step->rule.distinct_invocation_paths, step->rule.command_budget_phase,
      completion_live, completion_live ? step->rule.budget_exits : 0u);
  if (error != SG_OK)
    return error;
  uint16_t edge = memo->stream.unproved;
  bool any = flow && memo->stream.count != 0;
  if (edge == UINT16_MAX && any) {
    uint8_t cap = explicit_distinct_key_cap(step->rule.action)
                      ? (uint8_t)step->rule.max_attempts
                      : distinct_target_cap(step->rule.action);
    if (cap)
      edge = cached_sparse_distinct_edge(flow, reached, schedule, memo, cap);
    else
      edge = cached_open_attempt_edge(flow, reached, schedule, memo,
                                      step->rule.max_attempts, total,
                                      completion_live);
  }
  if (edge != UINT16_MAX &&
      (!proof_only || memo->stream.unproved == UINT16_MAX)) {
    bool invoked = (edge & OPEN_STREAM_INVOKE) != 0;
    uint32_t owner = invoked ? edge & ~OPEN_STREAM_INVOKE
                             : setup_edge_owner(graph, &graph->edges[edge]);
    consider(best, rank, step, proof_only ? FACT_YES : FACT_UNKNOWN,
             invoked ? UINT32_MAX : edge, UINT32_MAX, owner, UINT32_MAX);
  }
  return SG_OK;
}

/* A command-only rule assigns a common label to its selected forms. */
static SHELL_NONNULL(1, 2, 3, 4) fact_truth_t
    retry_command_subject(command_subject_index_t *subjects,
                          const shell_dep_node_t *node,
                          const st_policy_t *policy, sg_error_t *error) {
  if (node->type != SHELL_NODE_CMD || node->cmd.kind != SHELL_COMMAND_SIMPLE ||
      !node->cmd.token_count)
    return FACT_NO;
  if (!direct_operand_owner(&node->cmd))
    return FACT_UNKNOWN;
  return memoized_command_test(subjects, node, policy, error);
}

static SHELL_NONNULL(1, 2, 3, 4, 5, 6, 7) fact_truth_t
    selected_helper_key(const shell_dep_node_t *node,
                        const sg_effect_clause_t *selector,
                        operand_storage_t *storage, sg_error_t *error,
                        command_subject_index_t *subjects,
                        unsigned char argv[EFFECT_ARGV_CAPACITY],
                        sg_effect_operand_bytes_t *key) {
  if (node->type != SHELL_NODE_CMD || node->cmd.kind != SHELL_COMMAND_SIMPLE ||
      !node->cmd.token_count)
    return FACT_NO;
  effect_argv_cursor_t cursor = {0};
  const sg_effect_operand_model_t *model = selector->operand_model;
  effect_argv_scope_t scope =
      frame_modeled_argv(node, model, storage, subjects, argv, &cursor);
  if (scope != EFFECT_ARGV_EXACT)
    return scope == EFFECT_ARGV_OUTSIDE ? FACT_NO : FACT_UNKNOWN;
  fact_truth_t subject = framed_command_test(node, selector->owner_policy, argv,
                                             cursor.used, subjects, error);
  if (subject != FACT_YES)
    return subject;
  if (selector->owner_policy != model->shape_policy &&
      framed_command_test(node, model->shape_policy, argv, cursor.used,
                          subjects, error) != FACT_YES)
    return FACT_UNKNOWN;
  shell_netstring_view_t head, field;
  fact_truth_t selected =
      framed_helper_key_field(selector, argv, &cursor, &head, &field, error);
  if (selected != FACT_YES)
    return selected;
  if (!project_helper_key_bytes(model, &field, key))
    return FACT_UNKNOWN;
  return FACT_YES;
}

/* Select once from the independently admitted frame. The raw bytes borrow
 * either the caller's operand storage or its helper argv frame. */
static SHELL_NONNULL(1, 2, 3, 4, 5, 6, 7) fact_truth_t
    selected_declared_route_bytes(const shell_dep_node_t *node,
                                  const sg_effect_clause_t *selector,
                                  operand_storage_t *storage, sg_error_t *error,
                                  command_subject_index_t *subjects,
                                  unsigned char argv[EFFECT_ARGV_CAPACITY],
                                  sg_effect_operand_bytes_t *key) {
  return selector->kind == SG_EFFECT_COMMAND_HELPER_KEY
             ? selected_helper_key(node, selector, storage, error, subjects,
                                   argv, key)
             : selected_command_key(node, selector, storage, key, error,
                                    subjects, NULL);
}

/* Exact projection still requires one identity. For a finite may-reset
 * set, the same admitted bytes can instead be projected onto each known CWD. */
static SHELL_NONNULL(1, 2, 3, 6) bool route_command_lexical_key(
    const shell_dep_graph_t *graph, const shell_dep_cmd_t *cmd,
    const sg_effect_operand_model_t *model, sg_effect_operand_bytes_t key,
    uint16_t cwd_alternate, effect_file_key_t *path) {
  if (key.data[0] == '/' || !model->route_key_relative_to_invocation)
    return absolute_lexical_operand_key(graph, key, path);
  if (!cwd_alternate && (!cmd->cwd_known || !cmd->cwd_absolute))
    return false;
  return lexical_operand_key_at(
      graph, key, cwd_alternate ? cwd_alternate - 1u : cmd->cwd_offset, path);
}

static SHELL_NONNULL(1, 2, 3, 4, 5, 6, 7, 8, 9) fact_truth_t
    selected_route_command_key(const shell_dep_graph_t *graph,
                               const shell_dep_node_t *node,
                               const sg_effect_clause_t *selector,
                               operand_storage_t *storage, sg_error_t *error,
                               command_subject_index_t *subjects,
                               unsigned char argv[EFFECT_ARGV_CAPACITY],
                               effect_file_key_t *path,
                               sg_effect_operand_bytes_t *key) {
  fact_truth_t selected = selected_declared_route_bytes(
      node, selector, storage, error, subjects, argv, key);
  if (selected == FACT_YES &&
      selector->operand_model->lexical_absolute_route_key) {
    const shell_dep_cmd_t *cmd = &node->cmd;
    const sg_effect_operand_model_t *model = selector->operand_model;
    if ((key->data[0] != '/' && model->route_key_relative_to_invocation &&
         cmd->cwd_alternate) ||
        !route_command_lexical_key(graph, cmd, model, *key, 0, path))
      return FACT_UNKNOWN;
    *key = (sg_effect_operand_bytes_t){path->bytes, path->length};
  }
  return selected;
}

/* Return at most two tracked labels, or UINT16_MAX if even the cover is
 * incomplete. Lookup-only ignores unrelated targets while resetting a
 * proof; new labels support conservative co-occurrence checks. Cover
 * membership alone cannot establish a producer or consumer key. */
static SHELL_NONNULL(1, 2, 3, 4, 5, 6, 7) uint16_t possible_command_cover_keys(
    const shell_dep_graph_t *graph, const shell_dep_node_t *node,
    const sg_effect_clause_t *selector, route_keys_t *keys,
    operand_storage_t *storage, sg_error_t *error,
    command_subject_index_t *subjects, bool create) {
  unsigned char argv[EFFECT_ARGV_CAPACITY];
  sg_effect_operand_bytes_t raw;
  fact_truth_t selected = selected_declared_route_bytes(
      node, selector, storage, error, subjects, argv, &raw);
  if (selected != FACT_YES)
    return selected == FACT_NO ? 0 : UINT16_MAX;
  const sg_effect_operand_model_t *model = selector->operand_model;
  if (!model->lexical_absolute_route_key) {
    uint8_t label =
        create ? route_key_label(keys, raw.data, (uint16_t)raw.length)
               : route_key_lookup(keys, raw.data, (uint16_t)raw.length);
    return !label && create ? UINT16_MAX : label;
  }

  const shell_dep_cmd_t *cmd = &node->cmd;
  uint16_t alt = raw.data[0] != '/' && model->route_key_relative_to_invocation
                     ? cmd->cwd_alternate
                     : 0;
  effect_file_key_t path;
  uint16_t labels = 0;
  for (unsigned lane = 0; lane < 1u + !!alt; ++lane) {
    /* Both lanes of an alternate cover already designate absolute dirs. */
    bool projected =
        alt && !lane
            ? lexical_operand_key_at(graph, raw, cmd->cwd_offset, &path)
            : route_command_lexical_key(graph, cmd, model, raw, lane ? alt : 0,
                                        &path);
    if (!projected)
      return UINT16_MAX;
    uint8_t label =
        create ? route_key_label(keys, path.bytes, (uint16_t)path.length)
               : route_key_lookup(keys, path.bytes, (uint16_t)path.length);
    if (!label && create)
      return UINT16_MAX;
    if (label && label != (uint8_t)labels)
      labels = labels ? labels | ((uint16_t)label << 8) : label;
  }
  return labels;
}

/* A lookup-only projection does not add unrelated identities. Callers give
 * unresolved operands or an exhausted arena their query-specific meaning. */
static SHELL_NONNULL(1, 2, 3, 4, 5, 6, 7) uint8_t
    classified_command_key(const shell_dep_graph_t *graph,
                           const shell_dep_node_t *node,
                           const sg_effect_clause_t *selector,
                           route_keys_t *keys, operand_storage_t *storage,
                           sg_error_t *error, command_subject_index_t *subjects,
                           bool create) {
  unsigned char argv[EFFECT_ARGV_CAPACITY];
  effect_file_key_t path;
  sg_effect_operand_bytes_t key;
  fact_truth_t selected = selected_route_command_key(
      graph, node, selector, storage, error, subjects, argv, &path, &key);
  if (selected != FACT_YES)
    return selected == FACT_NO ? 0 : ROUTE_KEY_UNRESOLVED;
  if (!create)
    return route_key_lookup(keys, key.data, (uint16_t)key.length);
  uint8_t label = route_key_label(keys, key.data, (uint16_t)key.length);
  return label ? label : ROUTE_KEY_UNRESOLVED;
}

/* A selected invocation observes its post-setup lexical binding. This is
 * not the origin open phase. NULL keys only asks whether the rule can apply
 * on a graph without complete control-flow evidence. */
static SHELL_NONNULL(1, 3, 5, 6) uint8_t
    bound_route_key(const shell_dep_graph_t *graph, uint8_t owner,
                    const sg_effect_clause_t *selector, route_keys_t *keys,
                    command_subject_index_t *subjects, sg_error_t *error,
                    bool create) {
  effect_file_key_t scratch;
  document_key_view_t view;
  fact_truth_t match = bound_route_view(graph, owner, selector, subjects, error,
                                        &scratch, &view);
  if (match == FACT_NO)
    return 0;
  if (match != FACT_YES || !keys)
    return ROUTE_KEY_UNRESOLVED;
  if (!create)
    return route_key_lookup(keys, view.path, (uint16_t)view.length);
  uint8_t key = route_key_label(keys, view.path, (uint16_t)view.length);
  return key ? key : ROUTE_KEY_UNRESOLVED;
}

static SHELL_NONNULL(1, 3, 4, 5, 6, 7) uint8_t
    classified_operand_route_key(const shell_dep_graph_t *graph, uint8_t owner,
                                 const sg_effect_clause_t *selector,
                                 route_keys_t *keys, operand_storage_t *storage,
                                 sg_error_t *error,
                                 command_subject_index_t *subjects, bool create,
                                 bool canonical) {
  const shell_dep_doc_t *doc;
  fact_truth_t match = selected_file_operand(graph, owner, selector, storage,
                                             &doc, error, subjects);
  if (match != FACT_YES)
    return match == FACT_UNKNOWN ? ROUTE_KEY_UNRESOLVED : 0;
  uint8_t key = classified_file_target(graph, doc, keys, create, canonical);
  return create && !key ? ROUTE_KEY_UNRESOLVED : key;
}

/* Called only for a validated byte key or modeled lexical file role. */
static SHELL_NONNULL(1, 3, 4, 5, 6, 7) uint8_t
    classified_route_key(const shell_dep_graph_t *graph, uint8_t owner,
                         const sg_effect_clause_t *selector, route_keys_t *keys,
                         operand_storage_t *storage, sg_error_t *error,
                         command_subject_index_t *subjects, bool create) {
  if (command_byte_key_kind(selector->kind))
    return classified_command_key(graph, &graph->nodes[owner], selector, keys,
                                  storage, error, subjects, create);
  if (route_binding_kind(selector->kind))
    return bound_route_key(graph, owner, selector, keys, subjects, error,
                           create);
  return classified_operand_route_key(graph, owner, selector, keys, storage,
                                      error, subjects, create, false);
}

static inline uint64_t route_invalidated_bits(uint8_t key, unsigned base,
                                              uint64_t all) {
  return key == ROUTE_KEY_UNRESOLVED ? all : shell_flow_label_bit(key, base);
}

/* A finite may-set does not mark untracked identities stale. */
static inline uint64_t route_possible_reset_bits(uint16_t labels, unsigned base,
                                                 uint64_t all) {
  return labels == UINT16_MAX
             ? all
             : shell_flow_label_bit((uint8_t)labels, base) |
                   shell_flow_label_bit((uint8_t)(labels >> 8), base);
}

/* Invocation observations precede effects of that invocation. Seed its
 * outgoing continuation so a query tests strictly later occurrences. */
static inline SHELL_NONNULL(1, 3) void route_seed_after(
    const shell_flow_graph_t *flow, uint16_t at, uint64_t *seeds,
    uint64_t bits) {
  if (!bits)
    return;
  const shell_flow_point_t *point = &flow->points[at];
  for (uint8_t e = 0; e < point->successor_count; ++e)
    seeds[point->successor[e]] |= bits;
}

/* Lookup only. Unknown operands cannot prove cleanup or verification;
 * a possible invalidator, in contrast, must retain its unresolved key.
 * Phase selection remains the caller's choice. */
static SHELL_NONNULL(1, 2, 3, 5, 6, 7, 8) sg_error_t project_open_key_phases(
    const shell_dep_graph_t *graph, const shell_flow_graph_t *flow,
    const uint16_t *points, uint16_t count, const sg_effect_clause_t *selector,
    route_keys_t *keys, command_subject_index_t *subjects, uint8_t *out,
    bool retain_unknown) {
  memset(out, 0, flow->point_count);
  operand_storage_t storage;
  sg_error_t error = SG_OK;
  for (uint16_t j = 0; j < count; ++j) {
    uint16_t at = points[j];
    uint8_t label =
        classified_route_key(graph, flow->points[at].owner, selector, keys,
                             &storage, &error, subjects, false);
    if (error != SG_OK)
      return error;
    if (retain_unknown || label != ROUTE_KEY_UNRESOLVED)
      out[at] = label;
  }
  return SG_OK;
}

/* Only already interned observer identities matter. A verified known
 * member clears its own lane. When non-NULL, unknown records owners
 * whose possible additional effects must not be used as proof. */
static SHELL_NONNULL(1, 2, 3, 5, 6, 7, 8) sg_error_t project_open_tail_keys(
    const shell_dep_graph_t *graph, const shell_flow_graph_t *flow,
    const uint16_t *points, uint16_t count, const sg_effect_clause_t *selector,
    route_keys_t *keys, command_subject_index_t *subjects,
    uint64_t planes[ROUTE_KEY_PLANES][SHELL_DEP_MAX_NODES],
    shell_flow_owner_set_t *unknown) {
  memset(planes, 0, sizeof(*planes) * ROUTE_KEY_PLANES);
  if (unknown)
    *unknown = (shell_flow_owner_set_t){0};
  operand_storage_t storage;
  unsigned fields = 0;
  for (uint16_t j = 0; j < count; ++j) {
    uint8_t owner = flow->points[points[j]].owner;
    const shell_dep_node_t *node = &graph->nodes[owner];
    unsigned char argv[EFFECT_ARGV_CAPACITY];
    path_tail_t tail;
    sg_error_t error = SG_OK;
    fact_truth_t subject = select_file_tail(node, selector, &storage, subjects,
                                            argv, &tail, &error, NULL);
    if (error != SG_OK)
      return error;
    if (subject == FACT_NO)
      continue;
    bool unresolved = subject != FACT_YES;
    while (subject == FACT_YES) {
      shell_dep_doc_t doc;
      fact_truth_t field = path_tail_next(&tail, &node->cmd, &doc);
      if (field == FACT_NO)
        break;
      if (++fields > SHELL_DEP_MAX_NODES)
        return SG_ERR_TRUNC;
      uint8_t label =
          field == FACT_YES
              ? classified_file_target(graph, &doc, keys, false, true)
              : ROUTE_KEY_UNRESOLVED;
      if (label == ROUTE_KEY_UNRESOLVED)
        unresolved = true;
      else if (label) {
        unsigned bit = label - 1u;
        planes[bit / 64u][owner] |= UINT64_C(1) << (bit % 64u);
      }
    }
    if (unknown && unresolved)
      shell_flow_owner_insert(unknown, owner);
  }
  return SG_OK;
}

/* Collect batch witnesses by the existing cleanup phase and path arena.
 * The stop projector does not promote uncertain argv members. Use the same
 * reverse traversal for capture observations and command-return observations.
 */
static SHELL_NONNULL(1, 2, 3, 5, 6, 7, 8, 10, 11, 12) sg_error_t
    batch_cleanup_bypass(const shell_dep_graph_t *graph,
                         const shell_flow_graph_t *flow,
                         const shell_flow_point_set_t *reached,
                         command_phase_span_t stop,
                         const sg_effect_clause_t *clean,
                         cleanup_flow_index_t *exits,
                         flow_schedule_cache_t *schedule, route_keys_t *keys,
                         const uint16_t *offsets, const uint8_t *labels,
                         command_subject_index_t *subjects, uint16_t *witness,
                         bool observe_after_stop) {
  bool multiple = clean->kind == SG_EFFECT_COMMAND_FILE_TAIL;
  union {
    uint64_t tail[ROUTE_KEY_PLANES][SHELL_DEP_MAX_NODES];
    uint8_t single[SHELL_FLOW_MAX_POINTS];
  } roles;
  sg_error_t error =
      multiple
          ? project_open_tail_keys(graph, flow, stop.points, stop.count, clean,
                                   keys, subjects, roles.tail, NULL)
          : project_open_key_phases(graph, flow, stop.points, stop.count, clean,
                                    keys, subjects, roles.single, false);
  if (error != SG_OK)
    return error;
  ensure_flow_schedule(flow, reached, schedule);
  const shell_flow_reverse_t *reverse = NULL;
  if (schedule->value.acyclic)
    ensure_cleanup_exits(flow, exits);
  else {
    ensure_cleanup_reverse(flow, exits);
    reverse = &exits->reverse;
  }
  *witness = SHELL_FLOW_NO_POINT;
  uint64_t masks[SHELL_FLOW_MAX_POINTS];
  for (unsigned base = 1; base <= keys->count; base += 64u) {
    unsigned lane = (base - 1u) / 64u;
    memset(masks, 0, flow->point_count * sizeof(*masks));
    for (uint16_t j = 0; j < stop.count; ++j) {
      uint16_t point = stop.points[j];
      masks[point] = multiple ? roles.tail[lane][flow->points[point].owner]
                              : shell_flow_label_bit(roles.single[point], base);
    }
    *witness = observe_after_stop
                   ? shell_flow_mask_exit_after_stop(
                         flow, &schedule->value, reverse, &exits->exit_points,
                         offsets, labels, masks, (uint8_t)base, keys->count)
                   : shell_flow_sparse_mask_exit_bypass(
                         flow, &schedule->value, reverse, &exits->exit_points,
                         offsets, labels, masks, (uint8_t)base, keys->count);
    if (*witness != SHELL_FLOW_NO_POINT)
      break;
  }
  return SG_OK;
}

static SHELL_NONNULL(1, 2, 4, 5, 6, 7, 8, 9) sg_error_t
    scoped_open_cleanup_witness(
        const shell_dep_graph_t *graph, const shell_flow_graph_t *flow,
        command_phase_span_t stop, const shell_flow_point_set_t *reached,
        const sg_effect_clause_t *clean, cleanup_flow_index_t *exits,
        flow_schedule_cache_t *schedule, open_route_stream_t *stream,
        command_subject_index_t *subjects, uint16_t *edge_out) {
  uint16_t at;
  if (clean->kind == SG_EFFECT_COMMAND_FILE_TAIL) {
    sg_error_t error = batch_cleanup_bypass(
        graph, flow, reached, stop, clean, exits, schedule, &stream->keys,
        stream->offsets, stream->labels, subjects, &at, false);
    if (error != SG_OK)
      return error;
  } else {
    uint8_t stops[SHELL_FLOW_MAX_POINTS];
    sg_error_t error =
        project_open_key_phases(graph, flow, stop.points, stop.count, clean,
                                &stream->keys, subjects, stops, false);
    if (error != SG_OK)
      return error;
    ensure_flow_schedule(flow, reached, schedule);
    const shell_flow_reverse_t *reverse = NULL;
    if (schedule->value.acyclic)
      ensure_cleanup_exits(flow, exits);
    else {
      ensure_cleanup_reverse(flow, exits);
      reverse = &exits->reverse;
    }
    at = shell_flow_sparse_label_exit_bypass(
        flow, &schedule->value, reverse, &exits->exit_points, stream->offsets,
        stream->labels, stops, stream->keys.count);
  }
  *edge_out = at == SHELL_FLOW_NO_POINT ? UINT16_MAX : stream->edges[at];
  return SG_OK;
}

/* The canonical stream gives one setup range for every selected open.
 * Keep the fixed-key reverse cut, including its shared postdominator
 * fast path. Testing setup rather than successful return keeps partial
 * setup failures among the routes that require cleanup. */
static SHELL_NONNULL(1, 2, 3, 4, 5, 6, 7, 8) sg_error_t
    exact_open_cleanup_witness(const shell_dep_graph_t *graph,
                               const shell_flow_graph_t *flow,
                               const shell_flow_command_index_t *commands,
                               const sg_effect_clause_t *clean,
                               cleanup_flow_index_t *exits,
                               const open_route_stream_t *stream,
                               command_subject_index_t *subjects,
                               uint16_t *edge_out, bool requires_success) {
  cleanup_cut_t cut;
  sg_error_t error = file_cleanup_cut(
      graph, flow, invocation_or_success_span(commands, requires_success),
      clean, exits, subjects, &cut);
  if (error != SG_OK)
    return error;
  if (stream->only_setup != SHELL_FLOW_NO_POINT) {
    *edge_out =
        cleanup_has_bypass(exits, cut.bypass, stream->only_setup, cut.singleton)
            ? stream->edges[0]
            : UINT16_MAX;
    return SG_OK;
  }
  *edge_out = UINT16_MAX;
  for (uint16_t j = 0; j < commands->setup_count; ++j) {
    uint16_t at = commands->setup[j];
    uint16_t slot = stream->offsets[at];
    if (slot != stream->offsets[at + 1u] &&
        cleanup_has_bypass(exits, cut.bypass, at, cut.singleton)) {
      *edge_out = stream->edges[slot];
      break;
    }
  }
  return SG_OK;
}

static SHELL_NONNULL(1, 2, 5, 6, 7, 8, 9, 10, 11, 12, 13) sg_error_t
    eval_open_cleanup(const sg_effect_step_t *step,
                      const shell_dep_graph_t *graph,
                      const shell_flow_graph_t *flow,
                      const shell_flow_command_index_t *commands,
                      const shell_flow_point_set_t *reached,
                      setup_open_index_t *opens, open_route_index_t *memo,
                      cleanup_flow_index_t *exits,
                      flow_schedule_cache_t *schedule, uint32_t *visits,
                      sg_effect_result_t *best, int *rank,
                      command_subject_index_t *subjects) {
  uint8_t captures = open_budget_captures(&step->rule.first);
  if (((captures & SG_CAPTURE_INPUT_OPENS) && !graph->input_opens_captured) ||
      ((captures & SG_CAPTURE_OUTPUT_OPENS) && !graph->output_opens_captured)) {
    consider(best, rank, step, FACT_UNKNOWN, UINT32_MAX, UINT32_MAX, UINT32_MAX,
             UINT32_MAX);
    return SG_OK;
  }
  if (graph->edge_count > SG_EFFECT_MAX_VISITS - *visits)
    return SG_ERR_TRUNC;
  *visits += graph->edge_count;
  sg_error_t error = prepare_open_route_index(
      graph, flow, commands, &step->rule.first, opens, subjects, memo, NULL,
      OPEN_STREAM_PER_KEY, false, 0, NULL, 0);
  if (error != SG_OK)
    return error;
  uint16_t edge = memo->stream.unproved;
  if (flow && edge == UINT16_MAX && memo->stream.count) {
    const sg_effect_clause_t *clean = &step->rule.second;
    unsigned charge = flow->point_count;
    if (clean->kind == SG_EFFECT_COMMAND_FILE_TAIL)
      charge += SHELL_DEP_MAX_NODES;
    if (charge > SG_EFFECT_MAX_VISITS - *visits)
      return SG_ERR_TRUNC;
    *visits += charge;
    bool requires_success = step->rule.cleanup_requires_success;
    if (!memo->cleanup || requires_success != memo->cleanup_requires_success ||
        !equal_route_selector(memo->cleanup, clean)) {
      error = clean->kind == SG_EFFECT_COMMAND_FILE_OPERAND && clean->path
                  ? exact_open_cleanup_witness(
                        graph, flow, commands, clean, exits, &memo->stream,
                        subjects, &memo->cleanup_witness, requires_success)
                  : scoped_open_cleanup_witness(
                        graph, flow,
                        invocation_or_success_span(commands, requires_success),
                        reached, clean, exits, schedule, &memo->stream,
                        subjects, &memo->cleanup_witness);
      if (error != SG_OK)
        return error;
      memo->cleanup = clean;
      memo->cleanup_requires_success = requires_success;
    }
    edge = memo->cleanup_witness;
  }
  if (edge != UINT16_MAX)
    consider(best, rank, step, FACT_UNKNOWN, edge, UINT32_MAX,
             setup_edge_owner(graph, &graph->edges[edge]), UINT32_MAX);
  return SG_OK;
}

/* A possible invalidating file need not reset unrelated keys. Borrow
 * the complete surviving descriptor alternatives if available. A missing
 * alternative list or unproved path still has the all-key reset. */
static SHELL_NONNULL(1, 2, 3, 4, 5, 6, 7, 8) sg_error_t
    project_open_binding_resets(
        const shell_dep_graph_t *graph, const shell_flow_graph_t *flow,
        const shell_flow_command_index_t *commands,
        const sg_effect_clause_t *selector, route_keys_t *keys,
        command_subject_index_t *subjects,
        uint64_t planes[ROUTE_KEY_PLANES][SHELL_DEP_MAX_NODES],
        shell_flow_owner_set_t *unknown) {
  memset(planes, 0, sizeof(*planes) * ROUTE_KEY_PLANES);
  *unknown = (shell_flow_owner_set_t){0};
  sg_error_t error = SG_OK;
  for (uint16_t j = 0; j < commands->invocation_count; ++j) {
    uint8_t owner = flow->points[commands->invocation[j]].owner;
    uint16_t labels = possible_binding_keys(graph, owner, selector, keys,
                                            subjects, &error, false);
    if (error != SG_OK)
      return error;
    if (labels == UINT16_MAX) {
      shell_flow_owner_insert(unknown, owner);
      continue;
    }
    for (; labels; labels >>= 8) {
      unsigned bit = (uint8_t)labels - 1u;
      planes[bit / 64u][owner] |= UINT64_C(1) << (bit % 64u);
    }
  }
  return SG_OK;
}

static SHELL_NONNULL(1, 2, 3, 4, 5) bool keyed_fresh_outputs(
    const shell_dep_graph_t *graph, const shell_flow_command_index_t *commands,
    setup_open_index_t *census, route_keys_t *keys,
    uint64_t (*writes)[SHELL_DEP_MAX_NODES]);

static SHELL_NONNULL(1, 2, 3, 4, 5, 6, 7) sg_error_t
    classify_command_phases(const shell_dep_graph_t *graph,
                            const shell_flow_graph_t *flow,
                            const uint16_t *phases,
                            const sg_effect_clause_t *selector,
                            route_keys_t *keys, uint8_t *labels,
                            command_subject_index_t *subjects, uint16_t count) {
  operand_storage_t storage;
  sg_error_t error = SG_OK;
  for (uint16_t j = 0; j < count; ++j) {
    uint8_t owner = flow->points[phases[j]].owner;
    labels[owner] = classified_route_key(graph, owner, selector, keys, &storage,
                                         &error, subjects, false);
    if (error != SG_OK)
      return error;
  }
  return SG_OK;
}

/* Entry carries "not yet verified" for each selected lexical path.
 * Only selected raw returns of the same key clear its lane. An owning
 * command cannot verify its own setup or invalidate that earlier open.
 * A possible declared mutation seeds its invocation's successors, including
 * failure; an unknown path can affect every selected key. */
static SHELL_NONNULL(1, 2, 3, 4, 5, 6, 7, 8, 9) sg_error_t
    scoped_open_verifier_witness(
        const shell_dep_graph_t *graph, const shell_flow_graph_t *flow,
        const shell_flow_command_index_t *commands,
        const shell_flow_point_set_t *reached,
        const sg_effect_clause_t *verifier, flow_schedule_cache_t *schedule,
        open_route_stream_t *stream, command_subject_index_t *subjects,
        uint16_t *edge_out, const sg_effect_clause_t *invalidator,
        setup_open_index_t *freshness_outputs, bool invocation,
        uint8_t returns) {
  bool multiple_barriers = verifier->kind == SG_EFFECT_COMMAND_FILE_TAIL;
  union {
    uint8_t single[SHELL_FLOW_MAX_POINTS];
    uint64_t tail[ROUTE_KEY_PLANES][SHELL_DEP_MAX_NODES];
  } barrier;
  shell_flow_owner_set_t opaque_producer;
  const uint16_t *points[2] = {commands->success, commands->failure};
  uint16_t counts[2] = {commands->success_count, commands->failure_count};
  bool either = returns == (PRIOR_RAW_SUCCESS | PRIOR_RAW_FAILURE);
  unsigned phase = returns == PRIOR_RAW_FAILURE;
  const uint16_t *projection =
      either || (multiple_barriers && freshness_outputs) ? commands->invocation
                                                         : points[phase];
  uint16_t count = either || (multiple_barriers && freshness_outputs)
                       ? commands->invocation_count
                       : counts[phase];
  uint8_t by_owner[SHELL_DEP_MAX_NODES] = {0};
  sg_error_t error =
      multiple_barriers
          ? project_open_tail_keys(graph, flow, projection, count, verifier,
                                   &stream->keys, subjects, barrier.tail,
                                   freshness_outputs ? &opaque_producer : NULL)
          : classify_command_phases(graph, flow, projection, verifier,
                                    &stream->keys, by_owner, subjects, count);
  if (error != SG_OK)
    return error;
  if (!multiple_barriers)
    memset(barrier.single, 0, flow->point_count);
  uint64_t available[ROUTE_KEY_PLANES] = {0};
  for (unsigned k = 0; k < 2; ++k) {
    if (!(returns & (1u << k)))
      continue;
    for (uint16_t j = 0; j < counts[k]; ++j) {
      uint16_t point = points[k][j];
      uint8_t owner = flow->points[point].owner;
      if (multiple_barriers) {
        for (unsigned lane = 0; lane < ROUTE_KEY_PLANES; ++lane)
          available[lane] |= barrier.tail[lane][owner];
      } else {
        unsigned label = by_owner[owner];
        if (label && label != ROUTE_KEY_UNRESOLVED) {
          unsigned bit = label - 1u;
          barrier.single[point] = (uint8_t)label;
          available[bit / 64u] |= UINT64_C(1) << (bit % 64u);
        }
      }
    }
  }
  /* The stream already excludes unreachable setups. If no selected
   * return establishes this key anywhere, no traversal can discharge it. */
  for (uint16_t j = 0; j < stream->count; ++j) {
    unsigned bit = stream->labels[j] - 1u;
    if (!(available[bit / 64u] & (UINT64_C(1) << (bit % 64u)))) {
      *edge_out = stream->edges[j];
      return SG_OK;
    }
  }
  union {
    uint8_t single[SHELL_FLOW_MAX_POINTS];
    uint64_t tail[ROUTE_KEY_PLANES][SHELL_DEP_MAX_NODES];
  } reset;
  shell_flow_owner_set_t opaque_reset;
  bool binding_reset = invalidator && route_binding_kind(invalidator->kind);
  bool multi =
      binding_reset ||
      (invalidator && invalidator->kind == SG_EFFECT_COMMAND_FILE_TAIL);
  if (invalidator) {
    error =
        binding_reset
            ? project_open_binding_resets(graph, flow, commands, invalidator,
                                          &stream->keys, subjects, reset.tail,
                                          &opaque_reset)
        : multi ? project_open_tail_keys(graph, flow, commands->invocation,
                                         commands->invocation_count,
                                         invalidator, &stream->keys, subjects,
                                         reset.tail, &opaque_reset)
                : project_open_key_phases(graph, flow, commands->invocation,
                                          commands->invocation_count,
                                          invalidator, &stream->keys, subjects,
                                          reset.single, true);
    if (error != SG_OK)
      return error;
  }
  uint64_t writes[ROUTE_KEY_PLANES][SHELL_DEP_MAX_NODES];
  uint8_t attempts[SHELL_FLOW_MAX_POINTS];
  if (freshness_outputs) {
    memset(writes, 0, sizeof writes);
    if (!keyed_fresh_outputs(graph, commands, freshness_outputs, &stream->keys,
                             writes)) {
      *edge_out = stream->edges[0];
      return SG_OK;
    }
    if (!multiple_barriers) {
      error = project_open_key_phases(graph, flow, commands->invocation,
                                      commands->invocation_count, verifier,
                                      &stream->keys, subjects, attempts, true);
      if (error != SG_OK)
        return error;
    }
  }
  ensure_flow_schedule(flow, reached, schedule);
  uint64_t seeds[SHELL_FLOW_MAX_POINTS];
  memset(seeds, 0, flow->point_count * sizeof(*seeds));
  for (unsigned base = 1; base <= stream->keys.count; base += 64u) {
    uint64_t all = shell_flow_label_plane(base, stream->keys.count);
    if (base != 1 && (invalidator || freshness_outputs))
      memset(seeds, 0, flow->point_count * sizeof(*seeds));
    if (invalidator) {
      for (uint16_t k = 0; k < commands->invocation_count; ++k) {
        uint16_t at = commands->invocation[k];
        uint64_t changed =
            !multi ? route_invalidated_bits(reset.single[at], base, all)
            : shell_flow_owner_contains(&opaque_reset, flow->points[at].owner)
                ? all
                : reset.tail[(base - 1u) / 64u][flow->points[at].owner];
        /* At invocation the declared mutation and input use can happen
         * in either order. An earlier setup open is already complete. */
        if (invocation && freshness_outputs)
          seeds[at] |= changed;
        else
          route_seed_after(flow, at, seeds, changed);
      }
    }
    if (freshness_outputs) {
      unsigned lane = (base - 1u) / 64u;
      for (uint16_t k = 0; k < commands->setup_count; ++k) {
        uint16_t at = commands->setup[k];
        seeds[at] |= writes[lane][flow->points[at].owner] & all;
      }
      for (uint16_t k = 0; k < commands->invocation_count; ++k) {
        uint16_t at = commands->invocation[k];
        uint8_t owner = flow->points[at].owner;
        seeds[at] |= writes[lane][owner] & all;
        uint64_t changed = !multiple_barriers
                               ? route_invalidated_bits(attempts[at], base, all)
                           : shell_flow_owner_contains(&opaque_producer, owner)
                               ? all
                               : barrier.tail[lane][owner];
        if (invocation)
          seeds[at] |= changed;
        else
          route_seed_after(flow, at, seeds, changed);
      }
    }
    seeds[SHELL_FLOW_ENTRY_ID] |= all;
    uint16_t j;
    if (multiple_barriers) {
      uint64_t masks[SHELL_FLOW_MAX_POINTS];
      unsigned lane = (base - 1u) / 64u;
      memset(masks, 0, flow->point_count * sizeof(*masks));
      for (unsigned k = 0; k < 2; ++k) {
        if (!(returns & (1u << k)))
          continue;
        for (uint16_t p = 0; p < counts[k]; ++p) {
          uint16_t point = points[k][p];
          masks[point] = barrier.tail[lane][flow->points[point].owner];
        }
      }
      j = shell_flow_sparse_mask_barrier(flow, &schedule->value, seeds,
                                         stream->offsets, stream->labels, masks,
                                         (uint8_t)base);
    } else {
      j = shell_flow_sparse_label_barrier(flow, &schedule->value, seeds,
                                          stream->offsets, stream->labels,
                                          barrier.single, (uint8_t)base);
    }
    if (j != SHELL_FLOW_NO_POINT) {
      *edge_out = stream->edges[j];
      return SG_OK;
    }
  }
  *edge_out = UINT16_MAX;
  return SG_OK;
}

/* Sparse observation stream shared by batch role policies and scalar
 * policies whose selected launch binding has retained alternatives. */
static SHELL_NONNULL(1, 2, 5, 6, 7, 8, 9, 10, 11) sg_error_t
    scoped_verification_witness(
        const sg_effect_step_t *step, const shell_dep_graph_t *graph,
        const shell_flow_graph_t *flow,
        const shell_flow_command_index_t *commands,
        const shell_flow_point_set_t *reached, setup_open_index_t *opens,
        open_route_index_t *memo, flow_schedule_cache_t *schedule,
        uint32_t *visits, command_subject_index_t *subjects, uint16_t *edge_out,
        bool invocation) {
  bool fresh = step->rule.action == SG_EFFECT_REQUIRE_FRESH_FILE_CAPTURED;
  uint32_t census_charge =
      invocation ? (flow ? commands->invocation_count : graph->node_count)
                 : graph->edge_count;
  if (invocation && step->rule.first.kind == SG_EFFECT_COMMAND_FILE_TAIL)
    census_charge += SHELL_DEP_MAX_NODES;
  if (census_charge > SG_EFFECT_MAX_VISITS - *visits)
    return SG_ERR_TRUNC;
  *visits += census_charge;
  sg_error_t error = prepare_open_route_index(
      graph, flow, commands, &step->rule.first, opens, subjects, memo,
      invocation ? &step->rule.first : NULL,
      invocation ? OPEN_STREAM_VERIFY_BINDINGS : OPEN_STREAM_PER_KEY, false, 0,
      NULL, 0);
  if (error != SG_OK)
    return error;
  uint16_t edge = memo->stream.unproved;
  if (flow && edge == UINT16_MAX && memo->stream.count && invocation && fresh &&
      !graph->output_opens_captured)
    edge = memo->stream.edges[0];
  if (flow && edge == UINT16_MAX && memo->stream.count) {
    const sg_effect_clause_t *verifier = &step->rule.second;
    const sg_effect_clause_t *invalidator = step->rule.invalidator;
    uint32_t charge = flow->point_count;
    if (verifier->kind == SG_EFFECT_COMMAND_FILE_TAIL)
      charge += SHELL_DEP_MAX_NODES;
    if (invalidator) {
      charge += commands->invocation_count;
      if (invalidator->kind == SG_EFFECT_COMMAND_FILE_TAIL)
        charge += SHELL_DEP_MAX_NODES;
    }
    if (fresh)
      charge += graph->edge_count + commands->invocation_count +
                commands->setup_count;
    if (charge > SG_EFFECT_MAX_VISITS - *visits)
      return SG_ERR_TRUNC;
    *visits += charge;
    uint8_t returns = prior_return_mask(step->rule.action);
    if (!memo->verifier || fresh != memo->verifier_fresh ||
        memo->verifier_return_mask != returns ||
        !equal_route_selector(memo->verifier, verifier) ||
        !equal_optional_route_selector(memo->invalidator, invalidator)) {
      error = scoped_open_verifier_witness(
          graph, flow, commands, reached, verifier, schedule, &memo->stream,
          subjects, &memo->verifier_witness, invalidator, fresh ? opens : NULL,
          invocation, returns);
      if (error != SG_OK)
        return error;
      memo->verifier = verifier;
      memo->verifier_return_mask = returns;
      memo->verifier_fresh = fresh;
      memo->invalidator = invalidator;
    }
    edge = memo->verifier_witness;
  }
  *edge_out = edge;
  return SG_OK;
}

static SHELL_NONNULL(1, 2, 5, 6, 7, 8, 9, 10, 11, 12) sg_error_t
    eval_scoped_open_verification(
        const sg_effect_step_t *step, const shell_dep_graph_t *graph,
        const shell_flow_graph_t *flow,
        const shell_flow_command_index_t *commands,
        const shell_flow_point_set_t *reached, setup_open_index_t *opens,
        open_route_index_t *memo, flow_schedule_cache_t *schedule,
        uint32_t *visits, sg_effect_result_t *best, int *rank,
        command_subject_index_t *subjects) {
  bool invocation = batch_invocation_verification(&step->rule);
  uint8_t captures = open_budget_captures(&step->rule.first);
  bool fresh = step->rule.action == SG_EFFECT_REQUIRE_FRESH_FILE_CAPTURED;
  if (!invocation &&
      (((captures & SG_CAPTURE_INPUT_OPENS) && !graph->input_opens_captured) ||
       (((captures & SG_CAPTURE_OUTPUT_OPENS) || fresh) &&
        !graph->output_opens_captured))) {
    consider(best, rank, step, FACT_UNKNOWN, UINT32_MAX, UINT32_MAX, UINT32_MAX,
             UINT32_MAX);
    return SG_OK;
  }
  uint16_t edge;
  sg_error_t error = scoped_verification_witness(
      step, graph, flow, commands, reached, opens, memo, schedule, visits,
      subjects, &edge, invocation);
  if (error != SG_OK)
    return error;
  if (edge != UINT16_MAX) {
    if (invocation)
      consider(best, rank, step, FACT_UNKNOWN, UINT32_MAX, UINT32_MAX,
               edge & ~OPEN_STREAM_INVOKE, UINT32_MAX);
    else
      consider(best, rank, step, FACT_UNKNOWN, edge, UINT32_MAX,
               setup_edge_owner(graph, &graph->edges[edge]), UINT32_MAX);
  }
  return SG_OK;
}

/* For a fixed-target selector, or without a modeled route, only the
 * fact that an occurrence may match matters. No identity is interned. */
static SHELL_NONNULL(1, 3, 4, 5, 6) fact_truth_t
    route_occurrence(const shell_dep_graph_t *graph, uint8_t owner,
                     const sg_effect_clause_t *selector,
                     operand_storage_t *storage, sg_error_t *error,
                     command_subject_index_t *subjects) {
  if (selector->kind == SG_EFFECT_COMMAND)
    return retry_command_subject(subjects, &graph->nodes[owner],
                                 selector->owner_policy, error);
  if (command_byte_key_kind(selector->kind)) {
    unsigned char argv[EFFECT_ARGV_CAPACITY];
    effect_file_key_t path;
    sg_effect_operand_bytes_t key;
    return selected_route_command_key(graph, &graph->nodes[owner], selector,
                                      storage, error, subjects, argv, &path,
                                      &key);
  }
  if (route_binding_kind(selector->kind))
    return bound_route_key(graph, owner, selector, NULL, subjects, error, false)
               ? FACT_UNKNOWN
               : FACT_NO;
  const shell_dep_doc_t *doc;
  return selected_file_operand(graph, owner, selector, storage, &doc, error,
                               subjects);
}

/* A finite alternative grade can establish a scope-wide upper bound even
 * without phase ordering. The low and high bytes are distinct lexical keys;
 * zero means excluded and UINT16_MAX marks a genuinely opaque binding. */
static SHELL_NONNULL(1, 2) uint16_t
    retained_binding_alternatives(const shell_dep_cmd_t *cmd,
                                  const sg_effect_clause_t *selector) {
  if (auxiliary_route_binding_kind(selector->kind))
    return 0; /* The current auxiliary capture has no finite union. */
  return launch_input_binding_kind(selector->kind)
             ? whole_launch_stdin_pair(cmd)
             : whole_launch_output_pair(cmd, selector->output_descriptor - 1u);
}

/* Keep single-key proofs on their usual fast path. Switch to the
 * shared sparse stream only on reached, retained binding alternatives. */
static SHELL_NONNULL(1, 2) bool has_retained_binding_choices(
    const shell_dep_node_t *node, const sg_effect_clause_t *selector) {
  if (node->type != SHELL_NODE_CMD || !route_binding_kind(selector->kind))
    return false;
  uint16_t choices = retained_binding_alternatives(&node->cmd, selector);
  return choices && choices != UINT16_MAX;
}

static SHELL_NONNULL(1, 3, 4, 5, 6) uint16_t
    possible_binding_keys(const shell_dep_graph_t *graph, uint8_t owner,
                          const sg_effect_clause_t *selector,
                          route_keys_t *keys, command_subject_index_t *subjects,
                          sg_error_t *error, bool create) {
  uint8_t key =
      bound_route_key(graph, owner, selector, keys, subjects, error, create);
  if (*error != SG_OK || key != ROUTE_KEY_UNRESOLVED)
    return key == ROUTE_KEY_UNRESOLVED ? UINT16_MAX : key;
  return finite_binding_keys(graph, &graph->nodes[owner], selector, NULL, keys,
                             subjects, error, create, false);
}

/* In aggregate proof mode, no pathname labels need interning: prove that
 * every retained alternative contributes the same one invocation count. */
static SHELL_NONNULL(1, 2, 3, 5, 6, 7) uint16_t
    finite_binding_keys(const shell_dep_graph_t *graph,
                        const shell_dep_node_t *node,
                        const sg_effect_clause_t *selector,
                        const sg_effect_clause_t *extra_scope,
                        route_keys_t *keys, command_subject_index_t *subjects,
                        sg_error_t *error, bool create, bool prove_all) {
  const shell_dep_cmd_t *cmd = &node->cmd;
  uint16_t pack = retained_binding_alternatives(cmd, selector);
  if (!pack || pack == UINT16_MAX ||
      memoized_command_test(subjects, node, selector->owner_policy, error) !=
          FACT_YES)
    return UINT16_MAX;

  uint16_t labels = 0;
  while (pack) {
    effect_file_key_t scratch;
    document_key_view_t view = retained_document_key(
        graph, (uint8_t)pack - 1u, subjects->document_keys, &scratch);
    fact_truth_t scope = bound_route_scope(graph, cmd, selector, &view);
    if (scope == FACT_UNKNOWN)
      return UINT16_MAX;
    if (scope == FACT_NO && prove_all)
      return 0;
    if (scope == FACT_YES) {
      if (extra_scope && extra_scope->path)
        scope = test_file_identity(view.path, view.length, view.parent,
                                   extra_scope);
      if (scope == FACT_UNKNOWN)
        return UINT16_MAX;
      if (scope == FACT_NO) {
        if (prove_all)
          return 0;
        pack >>= 8;
        continue;
      }
      if (prove_all && (view.length == FILE_KEY_UNKNOWN || view.parent))
        return 0;
      uint8_t key =
          prove_all ? 1
          : create  ? route_key_label(keys, view.path, (uint16_t)view.length)
                    : route_key_lookup(keys, view.path, (uint16_t)view.length);
      if (!key && create)
        return UINT16_MAX;
      if (key && key != (uint8_t)labels)
        labels = labels ? labels | ((uint16_t)key << 8) : key;
    }
    pack >>= 8;
  }
  return labels;
}

/* Without flow, only a finite binding set can discharge a nonvacuous
 * proof: it bounds distinct keys, but tells us nothing about repetition. */
static SHELL_NONNULL(1, 3, 4, 5, 6, 7) sg_error_t
    collect_route_labels(const shell_dep_graph_t *graph,
                         const shell_flow_graph_t *flow,
                         const shell_flow_command_index_t *commands,
                         const sg_effect_clause_t *selector,
                         route_label_index_t *index,
                         command_subject_index_t *subjects, uint8_t *labels,
                         const shell_flow_point_set_t *completion_live) {
  sg_error_t error = SG_OK;
  operand_storage_t storage;
  route_keys_t keys;
  bool binding = route_binding_kind(selector->kind);
  bool one_key = selector->kind == SG_EFFECT_COMMAND ||
                 (selector->path && !route_binding_kind(selector->kind));
  if ((flow && !one_key) || binding)
    route_keys_init(&keys);
  else
    keys.count = 0;
  unsigned size = flow ? flow->point_count : graph->node_count;
  memset(labels, 0, size);
  uint8_t witness = SHELL_FLOW_NO_OWNER, ambiguous = SHELL_FLOW_NO_OWNER;
  uint16_t only = SHELL_FLOW_NO_POINT;
  bool any = false;
  unsigned candidates = flow ? commands->invocation_count : size;
  for (uint16_t j = 0; j < candidates; ++j) {
    uint16_t i = flow ? commands->invocation[j] : j;
    /* Off-completion points cannot feed a live point: this is a reverse
     * closure. Filter observations, not the shared DAG/SCC topology. */
    if (completion_live && !shell_flow_point_contains(completion_live, i))
      continue;
    uint8_t owner = flow ? flow->points[i].owner : (uint8_t)i;
    uint8_t key;
    bool possible_alternatives = false;
    if (binding) {
      uint16_t possible = possible_binding_keys(graph, owner, selector, &keys,
                                                subjects, &error, true);
      key = possible == UINT16_MAX ? ROUTE_KEY_UNRESOLVED : (uint8_t)possible;
      possible_alternatives = possible != UINT16_MAX && (possible >> 8) != 0;
    } else if (flow && !one_key) {
      const shell_dep_node_t *node = &graph->nodes[owner];
      if (command_byte_key_kind(selector->kind) &&
          selector->operand_model->route_key_relative_to_invocation &&
          node->cmd.cwd_alternate) {
        uint16_t possible = possible_command_cover_keys(
            graph, node, selector, &keys, &storage, &error, subjects, true);
        key = (uint8_t)possible;
        possible_alternatives = possible != UINT16_MAX && (possible >> 8) != 0;
      } else {
        key = classified_route_key(graph, owner, selector, &keys, &storage,
                                   &error, subjects, true);
      }
    } else {
      fact_truth_t match =
          route_occurrence(graph, owner, selector, &storage, &error, subjects);
      key = match == FACT_YES       ? 1
            : match == FACT_UNKNOWN ? ROUTE_KEY_UNRESOLVED
                                    : 0;
    }
    if (error != SG_OK)
      return error;
    if (!key)
      continue;
    if (key == ROUTE_KEY_UNRESOLVED || (!flow && !binding)) {
      witness = owner;
      break;
    }
    if ((!flow || possible_alternatives) && ambiguous == SHELL_FLOW_NO_OWNER)
      ambiguous = owner;
    only = any ? SHELL_FLOW_NO_POINT : i;
    any = true;
    if (one_key)
      keys.count = 1;
    labels[i] = key;
  }
  index->only_occurrence = only;
  index->selected_labels = keys.count;
  index->unresolved_owner = witness;
  index->ambiguous_owner = ambiguous;
  index->selector = selector;
  if (keys.count && witness == SHELL_FLOW_NO_OWNER)
    prepare_route_labels(&index->memo, labels, size);
  return SG_OK;
}

static SHELL_NONNULL(1, 2, 4, 5, 6, 7, 8, 9, 10, 11, 13, 14) sg_error_t
    eval_route_requirement(
        const sg_effect_step_t *step, const shell_dep_graph_t *graph,
        const shell_flow_graph_t *flow,
        const shell_flow_command_index_t *commands,
        const shell_flow_point_set_t *reached, route_label_index_t *index,
        flow_schedule_cache_t *schedule, uint32_t *visits,
        sg_effect_result_t *best, int *rank, command_subject_index_t *subjects,
        const shell_flow_point_set_t *completion_live,
        setup_open_index_t *opens, open_route_index_t *open_memo) {
  unsigned size = flow ? flow->point_count : graph->node_count;
  if (size > SG_EFFECT_MAX_VISITS - *visits)
    return SG_ERR_TRUNC;
  /* Memo hits still consume the established logical census charge. */
  *visits += size;
  const sg_effect_clause_t *selector = &step->rule.first;
  uint8_t completion_mask = completion_live ? step->rule.budget_exits : 0u;
  if (!index->selector || index->completion_mask != completion_mask ||
      !equal_route_selector(selector, index->selector)) {
    uint8_t labels[SHELL_FLOW_MAX_POINTS];
    sg_error_t error =
        collect_route_labels(graph, flow, commands, selector, index, subjects,
                             labels, completion_live);
    if (error != SG_OK)
      return error;
    index->completion_mask = completion_mask;
  }
  uint8_t witness = index->unresolved_owner;
  if (witness == SHELL_FLOW_NO_OWNER && index->selected_labels) {
    uint16_t conflict = SHELL_FLOW_NO_POINT;
    bool retries = step->route_query >= ROUTE_LABEL_REPEAT;
    uint8_t cap = distinct_target_cap(step->rule.action);
    bool above_cap = cap && index->selected_labels > cap;
    if (!flow) {
      if (retries || above_cap)
        witness = index->ambiguous_owner;
    } else if (index->ambiguous_owner != SHELL_FLOW_NO_OWNER &&
               (retries || above_cap)) {
      /* A sole non-repeating invocation uses at most one actual
       * binding. Otherwise the union of each point's candidates is a
       * conservative upper bound on distinct keys on each route. */
      if (!retries && index->only_occurrence != SHELL_FLOW_NO_POINT &&
          !route_point_can_repeat(flow, reached, schedule,
                                  index->only_occurrence))
        return SG_OK;
      uint32_t charge = flow->point_count + commands->invocation_count;
      if (charge > SG_EFFECT_MAX_VISITS - *visits)
        return SG_ERR_TRUNC;
      *visits += charge;
      sg_error_t error = prepare_open_route_index(
          graph, flow, commands, selector, opens, subjects, open_memo, selector,
          OPEN_STREAM_VERIFY_BINDINGS, false, 0, completion_live,
          completion_mask);
      if (error != SG_OK)
        return error;
      uint16_t edge = open_memo->stream.unproved;
      if (edge == UINT16_MAX && open_memo->stream.count) {
        if (retries) {
          uint8_t limit =
              (uint8_t)(1u + step->route_query - ROUTE_LABEL_REPEAT);
          edge = cached_open_attempt_edge(flow, reached, schedule, open_memo,
                                          limit, false, completion_live);
        } else {
          edge = cached_sparse_distinct_edge(flow, reached, schedule, open_memo,
                                             cap);
        }
      }
      if (edge != UINT16_MAX)
        witness = (uint8_t)(edge & ~OPEN_STREAM_INVOKE);
    } else if (retries)
      conflict = memoized_route_repeat(flow, reached, index, schedule,
                                       (route_query_t)step->route_query);
    else if (above_cap)
      conflict = memoized_route_budget(flow, reached, index, schedule,
                                       (route_query_t)step->route_query);
    if (conflict != SHELL_FLOW_NO_POINT)
      witness = flow->points[conflict].owner;
  }
  if (witness != SHELL_FLOW_NO_OWNER)
    consider(best, rank, step, FACT_UNKNOWN, UINT32_MAX, UINT32_MAX, witness,
             UINT32_MAX);
  return SG_OK;
}

/* Without a certified CFG, any possible creator leaves keyed cleanup
 * unproved. Retained operands do not establish exit coverage. */
static SHELL_NONNULL(1, 2, 3, 4) sg_error_t
    unmodeled_key_subject(const shell_dep_graph_t *graph,
                          const sg_effect_clause_t *creator,
                          command_subject_index_t *subjects,
                          uint8_t *owner_out) {
  operand_storage_t storage;
  sg_error_t error = SG_OK;
  for (uint16_t i = 0; i < graph->node_count; ++i) {
    fact_truth_t match = route_occurrence(graph, (uint8_t)i, creator, &storage,
                                          &error, subjects);
    if (error != SG_OK)
      return error;
    if (match != FACT_NO) {
      *owner_out = (uint8_t)i;
      break;
    }
  }
  return SG_OK;
}

/* Project existing phase data without rescanning the whole graph. */
static SHELL_NONNULL(1, 2, 4) void project_nonzero_phase(
    const uint16_t *points, const uint8_t *labels, uint16_t count,
    shell_flow_point_set_t *out) {
  for (uint16_t j = 0; j < count; ++j) {
    uint16_t at = points[j];
    if (labels[at])
      shell_flow_point_insert(out, at);
  }
}

enum { CLEANUP_MANY_STOPS = UINT16_MAX };
_Static_assert(SHELL_FLOW_MAX_POINTS < CLEANUP_MANY_STOPS,
               "one-based cleanup point must not alias multiple stops");

static inline SHELL_NONNULL(1) bool note_cleanup_stop(uint16_t *sites,
                                                      uint8_t key,
                                                      uint16_t at) {
  bool first = !sites[key];
  sites[key] = first ? at + 1u : CLEANUP_MANY_STOPS;
  return first;
}
/* Elide only observations that have been answered exactly. A missing
 * cleanup still needs a completing path; a dead-end return is not a
 * violation. A warm tree can also answer all singleton cuts. */
static SHELL_NONNULL(1, 3, 4, 5, 6) uint16_t
    settle_simple_cleanup(const shell_flow_graph_t *flow,
                          cleanup_seed_view_t seeds,
                          cleanup_flow_index_t *index, const uint16_t *sites,
                          uint8_t *observe, uint8_t *last_pending_key,
                          bool requires_success) {
  const shell_flow_point_set_t *uncut = NULL;
  *last_pending_key = 0;
  for (uint16_t j = 0; j < seeds.count; ++j) {
    uint16_t at = cleanup_seed_at(seeds, j);
    uint8_t key = observe[at];
    if (!key)
      continue;
    uint16_t site = sites[key];
    if (site == CLEANUP_MANY_STOPS || (site && !index->completion_ready)) {
      if (key > *last_pending_key)
        *last_pending_key = key;
      continue;
    }
    if (!site && !index->completion_ready && !uncut)
      uncut = cleanup_bypass(flow, index, NULL, SHELL_FLOW_NO_POINT);
    uint16_t single = site ? site - 1u : SHELL_FLOW_NO_POINT;
    if (creator_cleanup_bypass(flow, index, uncut, at, single,
                               requires_success))
      return at;
    observe[at] = 0;
  }
  return SHELL_FLOW_NO_POINT;
}

/* Try one missing-stop obligation without first building reverse adjacency.
 * A negative answer is local to this creator; it says nothing about the
 * completions of other creators, including other creations of the same key. */
static SHELL_NONNULL(1, 3, 4, 5) uint16_t
    probe_missing_cleanup_completion(const shell_flow_graph_t *flow,
                                     cleanup_seed_view_t seeds,
                                     cleanup_flow_index_t *index,
                                     const uint16_t *sites, uint8_t *observe) {
  for (uint16_t j = 0; j < seeds.count; ++j) {
    uint16_t at = cleanup_seed_at(seeds, j);
    uint8_t key = observe[at];
    if (!key || sites[key])
      continue;
    ensure_cleanup_exits(flow, index);
    if (shell_flow_find_reached(flow, at, &index->exit_points) !=
        SHELL_FLOW_NO_POINT)
      return at;
    observe[at] = 0;
    break;
  }
  return SHELL_FLOW_NO_POINT;
}

/* Each raw return observes the same creator argv and launch binding.
 * Resolve its associated
 * members once, and emit the bounded label span only at a possible return
 * that can reach a selected completion. Never infer creation on setup failure.
 */
static SHELL_NONNULL(1, 2, 4, 5, 6, 7, 8, 9, 10) sg_error_t
    multi_creator_cleanup_witness(const sg_effect_step_t *step,
                                  const shell_dep_graph_t *graph,
                                  const shell_flow_graph_t *flow,
                                  const shell_flow_command_index_t *commands,
                                  const shell_flow_point_set_t *reached,
                                  cleanup_flow_index_t *exits,
                                  flow_schedule_cache_t *schedule,
                                  uint32_t *visits, uint8_t *owner_out,
                                  command_subject_index_t *subjects) {
  *owner_out = SHELL_FLOW_NO_OWNER;
  sg_error_t error = SG_OK;
  operand_storage_t storage;
  const sg_effect_clause_t *creator = &step->rule.first;
  bool binding = route_binding_kind(creator->kind);
  bool command_key = command_byte_key_kind(creator->kind);
  if (!flow) {
    if (graph->node_count > SG_EFFECT_MAX_VISITS - *visits)
      return SG_ERR_TRUNC;
    *visits += graph->node_count;
    for (uint32_t owner = 0; owner < graph->node_count; ++owner) {
      unsigned char argv[EFFECT_ARGV_CAPACITY];
      path_tail_t tail;
      fact_truth_t subject =
          binding || command_key
              ? route_occurrence(graph, (uint8_t)owner, creator, &storage,
                                 &error, subjects)
              : select_file_tail(&graph->nodes[owner], &step->rule.first,
                                 &storage, subjects, argv, &tail, &error, NULL);
      if (error != SG_OK)
        return error;
      if (subject != FACT_NO) {
        *owner_out = (uint8_t)owner;
        break;
      }
    }
    return SG_OK;
  }
  unsigned charge = 2u * flow->point_count + 2u * SHELL_DEP_MAX_NODES;
  if (charge > SG_EFFECT_MAX_VISITS - *visits)
    return SG_ERR_TRUNC;
  *visits += charge;
  const shell_flow_point_set_t *live = cleanup_uncut(flow, exits);
  cleanup_seed_view_t seeds =
      cleanup_seeds(commands, cleanup_creator_returns(step->rule.action));
  shell_flow_point_set_t active = {0};
  uint8_t starts[SHELL_DEP_MAX_NODES], counts[SHELL_DEP_MAX_NODES];
  memset(counts, UINT8_MAX, sizeof counts);
  uint8_t source_labels[SHELL_DEP_MAX_NODES];
  uint16_t used = 0;
  route_keys_t keys;
  route_keys_init(&keys);
  for (uint16_t j = 0; j < seeds.count; ++j) {
    uint16_t at = cleanup_seed_at(seeds, j);
    if (!shell_flow_point_contains(live, at))
      continue;
    shell_flow_point_insert(&active, at);
    uint8_t owner = flow->points[at].owner;
    if (counts[owner] != UINT8_MAX)
      continue;
    counts[owner] = 0;
    starts[owner] = (uint8_t)used;
    if (binding || command_key) {
      uint16_t labels =
          binding ? possible_binding_keys(graph, owner, creator, &keys,
                                          subjects, &error, true)
                  : possible_command_cover_keys(graph, &graph->nodes[owner],
                                                creator, &keys, &storage,
                                                &error, subjects, true);
      if (error != SG_OK)
        return error;
      uint8_t count = labels >> 8 ? 2 : labels ? 1 : 0;
      if (labels == UINT16_MAX || count > SHELL_DEP_MAX_NODES - used) {
        *owner_out = owner;
        return SG_OK;
      }
      counts[owner] = count;
      for (; labels; labels >>= 8)
        source_labels[used++] = (uint8_t)labels;
      continue;
    }
    unsigned char argv[EFFECT_ARGV_CAPACITY];
    path_tail_t tail;
    const shell_dep_node_t *node = &graph->nodes[owner];
    fact_truth_t role = select_file_tail(node, &step->rule.first, &storage,
                                         subjects, argv, &tail, &error, NULL);
    if (error != SG_OK)
      return error;
    if (role == FACT_NO)
      continue;
    if (role != FACT_YES) {
      *owner_out = owner;
      return SG_OK;
    }
    shell_dep_doc_t doc;
    fact_truth_t field;
    while ((field = path_tail_next(&tail, &node->cmd, &doc)) != FACT_NO) {
      uint8_t label =
          field == FACT_YES
              ? classified_file_target(graph, &doc, &keys, true, true)
              : ROUTE_KEY_UNRESOLVED;
      if (label == ROUTE_KEY_UNRESOLVED || used == SHELL_DEP_MAX_NODES) {
        *owner_out = owner;
        return SG_OK;
      }
      source_labels[used++] = label;
      ++counts[owner];
    }
  }
  if (!used)
    return SG_OK;
  uint16_t offsets[SHELL_FLOW_MAX_POINTS + 1u];
  uint8_t observe[2u * SHELL_DEP_MAX_NODES];
  uint8_t owners[2u * SHELL_DEP_MAX_NODES];
  uint16_t next = 0;
  for (uint16_t at = 0; at < flow->point_count; ++at) {
    offsets[at] = next;
    if (!shell_flow_point_contains(&active, at))
      continue;
    uint8_t owner = flow->points[at].owner;
    uint8_t count = counts[owner];
    memcpy(observe + next, source_labels + starts[owner], count);
    memset(owners + next, owner, count);
    next += count;
  }
  offsets[flow->point_count] = next;
  uint16_t witness;
  error = batch_cleanup_bypass(
      graph, flow, reached,
      invocation_or_success_span(commands, step->rule.cleanup_requires_success),
      &step->rule.second, exits, schedule, &keys, offsets, observe, subjects,
      &witness, true);
  if (error == SG_OK && witness != SHELL_FLOW_NO_POINT)
    *owner_out = owners[witness];
  return error;
}

/* Only the creating invocation can supply a lexical key. Intern it once
 * even if its successful and failed returns both seed cleanup. A cleanup
 * for any other key cannot discharge this selected obligation. */
static SHELL_NONNULL(1, 2, 4, 5, 6, 7, 8, 9, 10) sg_error_t
    keyed_cleanup_witness(const sg_effect_step_t *step,
                          const shell_dep_graph_t *graph,
                          const shell_flow_graph_t *flow,
                          const shell_flow_command_index_t *commands,
                          const shell_flow_point_set_t *reached,
                          cleanup_flow_index_t *index,
                          flow_schedule_cache_t *schedule, uint32_t *visits,
                          uint8_t *owner_out,
                          command_subject_index_t *subjects) {
  if (step->rule.first.kind == SG_EFFECT_COMMAND_FILE_TAIL)
    return multi_creator_cleanup_witness(step, graph, flow, commands, reached,
                                         index, schedule, visits, owner_out,
                                         subjects);
  unsigned size = flow ? flow->point_count : graph->node_count;
  if (size > SG_EFFECT_MAX_VISITS - *visits)
    return SG_ERR_TRUNC;
  *visits += size;
  *owner_out = SHELL_FLOW_NO_OWNER;
  if (!flow)
    return unmodeled_key_subject(graph, &step->rule.first, subjects, owner_out);
  route_keys_t keys;
  route_keys_init(&keys);
  operand_storage_t storage;
  sg_error_t error = SG_OK;
  uint8_t witness = SHELL_FLOW_NO_OWNER;
  uint8_t observe[SHELL_FLOW_MAX_POINTS], stop[SHELL_FLOW_MAX_POINTS];
  memset(observe, 0, size);
  cleanup_seed_view_t seeds =
      cleanup_seeds(commands, cleanup_creator_returns(step->rule.action));
  uint8_t owner_key[SHELL_DEP_MAX_NODES];
  memset(owner_key, UINT8_MAX - 1u, graph->node_count);
  /* Seed the selected reached return phases, never descriptor setup.
   * In particular, both raw returns of one invocation share its binding. */
  for (uint16_t j = 0; j < seeds.count; ++j) {
    uint16_t at = cleanup_seed_at(seeds, j);
    uint8_t owner = flow->points[at].owner;
    uint8_t key = owner_key[owner];
    if (key == UINT8_MAX - 1u) {
      key = classified_route_key(graph, owner, &step->rule.first, &keys,
                                 &storage, &error, subjects, true);
      owner_key[owner] = key;
    }
    if (error != SG_OK)
      return error;
    if (key == ROUTE_KEY_UNRESOLVED) {
      const shell_dep_node_t *node = &graph->nodes[owner];
      const sg_effect_clause_t *creator = &step->rule.first;
      if (has_retained_binding_choices(node, creator) ||
          (command_byte_key_kind(creator->kind) &&
           creator->operand_model->route_key_relative_to_invocation &&
           node->cmd.cwd_alternate))
        return multi_creator_cleanup_witness(step, graph, flow, commands,
                                             reached, index, schedule, visits,
                                             owner_out, subjects);
      witness = owner;
      goto done;
    }
    observe[at] = key;
  }
  if (!keys.count)
    return SG_OK;

  if (size > SG_EFFECT_MAX_VISITS - *visits)
    return SG_ERR_TRUNC;
  *visits += size;

  command_phase_span_t stops =
      invocation_or_success_span(commands, step->rule.cleanup_requires_success);
  if (step->rule.second.kind == SG_EFFECT_COMMAND_FILE_TAIL) {
    if (SHELL_DEP_MAX_NODES > SG_EFFECT_MAX_VISITS - *visits)
      return SG_ERR_TRUNC;
    *visits += SHELL_DEP_MAX_NODES;
    uint16_t at;
    error = batch_cleanup_bypass(graph, flow, reached, stops,
                                 &step->rule.second, index, schedule, &keys,
                                 NULL, observe, subjects, &at, true);
    if (error != SG_OK)
      return error;
    if (at != SHELL_FLOW_NO_POINT)
      *owner_out = flow->points[at].owner;
    return SG_OK;
  }

  memset(stop, 0, size);
  uint16_t sites[SHELL_DEP_MAX_NODES + 1u];
  uint8_t stopped_keys = 0;
  memset(sites, 0, (keys.count + 1u) * sizeof(*sites));
  for (uint16_t j = 0; j < stops.count; ++j) {
    uint16_t p = stops.points[j];
    uint8_t key =
        classified_route_key(graph, flow->points[p].owner, &step->rule.second,
                             &keys, &storage, &error, subjects, false);
    if (error != SG_OK)
      return error;
    if (key && key != ROUTE_KEY_UNRESOLVED) {
      stop[p] = key;
      stopped_keys += note_cleanup_stop(sites, key, p);
    }
  }

  if (!index->reverse_ready && stopped_keys != keys.count) {
    uint16_t early =
        probe_missing_cleanup_completion(flow, seeds, index, sites, observe);
    if (early != SHELL_FLOW_NO_POINT) {
      witness = flow->points[early].owner;
      goto done;
    }
  }

  /* One identity reduces exactly to the existing cut-set query. Preserve
   * its laziness and singleton postdominator promotion. */
  if (keys.count == 1) {
    shell_flow_point_set_t cuts = {0};
    uint16_t single = SHELL_FLOW_NO_POINT;
    if (sites[1] == CLEANUP_MANY_STOPS) {
      project_nonzero_phase(stops.points, stop, stops.count, &cuts);
    } else if (sites[1]) {
      single = sites[1] - 1u;
      shell_flow_point_insert(&cuts, single);
    }
    const shell_flow_point_set_t *bypass =
        cleanup_bypass(flow, index, sites[1] ? &cuts : NULL, single);
    for (uint16_t j = 0; j < seeds.count; ++j) {
      uint16_t id = cleanup_seed_at(seeds, j);
      if (!observe[id])
        continue;
      if (creator_cleanup_bypass(flow, index, bypass, id, single,
                                 step->rule.cleanup_requires_success)) {
        witness = flow->points[id].owner;
        break;
      }
    }
    goto done;
  }

  uint8_t last_pending_key = keys.count;
  if (index->completion_ready ||
      (index->reverse_ready && stopped_keys != keys.count)) {
    uint16_t simple = settle_simple_cleanup(
        flow, seeds, index, sites, observe, &last_pending_key,
        step->rule.cleanup_requires_success);
    if (simple != SHELL_FLOW_NO_POINT)
      witness = flow->points[simple].owner;
    if (simple != SHELL_FLOW_NO_POINT || !last_pending_key)
      goto done;
  }

  /* If neither representation exists, an ordered sweep on a DAG avoids
   * writing the reverse adjacency. A warm reverse index can serve a few
   * one-offs before the shared promotion threshold. */
  if (index->reverse_ready)
    record_cold_route_proof(flow, reached, schedule);
  else
    ensure_flow_schedule(flow, reached, schedule);
  ensure_cleanup_exits(flow, index);
  uint16_t point;
  if (step->rule.cleanup_requires_success) {
    if (!cached_flow_order(schedule))
      ensure_cleanup_reverse(flow, index);
    point = shell_flow_label_exit_after_stop(
        flow, schedule->ready ? &schedule->value : NULL, &index->reverse,
        &index->exit_points, observe, stop, last_pending_key);
  } else if (cached_flow_order(schedule)) {
    point = shell_flow_label_exit_bypass_ordered(flow, &schedule->value.order,
                                                 &index->exit_points, observe,
                                                 stop, last_pending_key);
  } else {
    ensure_cleanup_reverse(flow, index);
    if (schedule->ready)
      point = shell_flow_label_exit_bypass_components(
          flow, &index->reverse, &schedule->value.components,
          &index->exit_points, observe, stop, last_pending_key);
    else
      point = shell_flow_label_exit_bypass(flow, &index->reverse,
                                           &index->exit_points, observe, stop,
                                           last_pending_key);
  }
  if (point != SHELL_FLOW_NO_POINT)
    witness = flow->points[point].owner;
done:
  *owner_out = witness;
  return SG_OK;
}

static SHELL_NONNULL(1, 2, 4, 5, 6, 7, 8, 9, 10, 11, 12) sg_error_t
    eval_keyed_cleanup(const sg_effect_step_t *step,
                       const shell_dep_graph_t *graph,
                       const shell_flow_graph_t *flow,
                       const shell_flow_command_index_t *commands,
                       const shell_flow_point_set_t *reached,
                       cleanup_flow_index_t *index,
                       flow_schedule_cache_t *schedule,
                       keyed_cleanup_memo_t *memo, uint32_t *visits,
                       sg_effect_result_t *best, int *rank,
                       command_subject_index_t *subjects) {
  const sg_effect_clause_t *create = &step->rule.first,
                           *clean = &step->rule.second;
  uint8_t witness;
  uint8_t returns = cleanup_creator_returns(step->rule.action);
  bool requires_success = step->rule.cleanup_requires_success;
  if (memo->create && returns == memo->returns &&
      requires_success == memo->requires_success &&
      equal_route_selector(create, memo->create) &&
      equal_route_selector(clean, memo->cleanup)) {
    if (memo->spent > SG_EFFECT_MAX_VISITS - *visits)
      return SG_ERR_TRUNC;
    *visits += memo->spent;
    witness = memo->owner;
  } else {
    uint32_t before = *visits;
    sg_error_t error =
        keyed_cleanup_witness(step, graph, flow, commands, reached, index,
                              schedule, visits, &witness, subjects);
    if (error != SG_OK)
      return error;
    *memo =
        (keyed_cleanup_memo_t){create,  clean,   (uint16_t)(*visits - before),
                               witness, returns, requires_success};
  }
  if (witness != SHELL_FLOW_NO_OWNER)
    consider(best, rank, step, FACT_UNKNOWN, UINT32_MAX, UINT32_MAX, witness,
             UINT32_MAX);
  return SG_OK;
}

/* Return UNKNOWN for an unplaceable possible output. Exact outputs for
 * unrelated keys do not participate. Preserve the existing conservative
 * treatment of retained writes lacking a certified setup/invocation phase. */
static SHELL_NONNULL(1, 2, 3, 4, 5) bool keyed_fresh_outputs(
    const shell_dep_graph_t *graph, const shell_flow_command_index_t *commands,
    setup_open_index_t *census, route_keys_t *keys,
    uint64_t (*writes)[SHELL_DEP_MAX_NODES]) {
  index_setup_opens(graph, commands, census);
  /* A single document can have both its opening edge and later byte
   * routes. Normalize it once for this evaluation's exact key table. */
  enum { DOCUMENT_UNREAD = UINT8_MAX - 1u };
  uint8_t labels[SHELL_DEP_MAX_NODES];
  memset(labels, DOCUMENT_UNREAD, sizeof labels);
  uint16_t count = (uint16_t)(census->count + census->other_count);
  for (uint16_t j = 0; j < count; ++j) {
    const shell_dep_edge_t *item =
        &graph->edges[indexed_file_output(census, j)];
    uint8_t phase =
        freshness_output_phase(commands, item, graph->output_opens_captured);
    if (phase == SHELL_FLOW_SETUP_UNREACHED)
      continue;
    uint8_t label = labels[item->to];
    if (label == DOCUMENT_UNREAD) {
      label = classified_file_target(graph, &graph->nodes[item->to].doc, keys,
                                     false, false);
      labels[item->to] = label;
    }
    if (!label)
      continue;
    if (phase == SHELL_FLOW_SETUP_UNMODELED)
      return false;
    for (unsigned plane = 0; plane < ROUTE_KEY_PLANES; ++plane)
      writes[plane][item->from] |=
          route_invalidated_bits(label, 1u + 64u * plane, UINT64_MAX);
  }
  return true;
}

/* Return the first observation without any reached success of its key.
 * A possible or unresolved producer is never a proof barrier. */
static SHELL_NONNULL(1, 2, 3, 4, 5) uint16_t
    route_missing_barrier(const shell_flow_graph_t *flow,
                          const shell_flow_command_index_t *commands,
                          const uint8_t *observe, const uint8_t *producer,
                          uint8_t *barrier, uint8_t return_mask) {
  bool repaired[SHELL_DEP_MAX_NODES + 1u] = {0};
  const uint16_t *phases[] = {commands->success, commands->failure};
  const uint16_t counts[] = {commands->success_count, commands->failure_count};
  for (unsigned r = 0; r < 2; ++r) {
    if (!(return_mask & (1u << r)))
      continue;
    for (uint16_t j = 0; j < counts[r]; ++j) {
      uint16_t at = phases[r][j];
      uint8_t key = producer[flow->points[at].owner];
      if (key && key != ROUTE_KEY_UNRESOLVED) {
        barrier[at] = key;
        repaired[key] = true;
      }
    }
  }
  /* Entry makes every key stale. No order or propagation is needed to
   * find a missing proof when its key has no reachable repair at all. */
  for (uint16_t j = 0; j < commands->invocation_count; ++j) {
    uint16_t p = commands->invocation[j];
    if (observe[p] && !repaired[observe[p]]) {
      return p;
    }
  }

  return SHELL_FLOW_NO_POINT;
}

static SHELL_NONNULL(1, 2, 3, 4, 5, 6) uint16_t
    project_single_key_cut(const shell_flow_graph_t *flow,
                           const shell_flow_command_index_t *commands,
                           const shell_flow_point_set_t *roots,
                           const uint8_t *observe, const uint8_t *barrier,
                           forward_cut_memo_t *cache, uint8_t return_mask) {
  shell_flow_point_set_t cuts = {0}, targets = {0};
  if (return_mask & PRIOR_RAW_SUCCESS)
    project_nonzero_phase(commands->success, barrier, commands->success_count,
                          &cuts);
  if (return_mask & PRIOR_RAW_FAILURE)
    project_nonzero_phase(commands->failure, barrier, commands->failure_count,
                          &cuts);
  project_nonzero_phase(commands->invocation, observe,
                        commands->invocation_count, &targets);
  return forward_cut_witness(flow, roots, &cuts, &targets, cache);
}

/* Several keys share a bit plane. A repair for one key cannot discharge
 * the pending state of another. Singleton callers use forward cut sets. */
static SHELL_NONNULL(1, 2, 3, 4, 5, 6) uint16_t
    route_plane_witness(const shell_flow_graph_t *flow,
                        const shell_flow_point_set_t *reached,
                        flow_schedule_cache_t *schedule, const uint64_t *seed,
                        const uint8_t *observe, const uint8_t *barrier,
                        uint8_t base) {
  ensure_flow_schedule(flow, reached, schedule);
  const shell_flow_order_t *order = cached_flow_order(schedule);
  return order ? shell_flow_label_barrier_ordered(flow, order, seed, observe,
                                                  barrier, base)
               : shell_flow_label_barrier_components(
                     flow, &schedule->value.components, seed, observe, barrier,
                     base);
}

static SHELL_NONNULL(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11) sg_error_t
    verify_binding_choices(const sg_effect_step_t *step,
                           const shell_dep_graph_t *graph,
                           const shell_flow_graph_t *flow,
                           const shell_flow_command_index_t *commands,
                           const shell_flow_point_set_t *reached,
                           setup_open_index_t *opens,
                           open_route_index_t *open_memo,
                           flow_schedule_cache_t *schedule, uint32_t *visits,
                           command_subject_index_t *subjects, uint8_t *owner) {
  uint16_t edge;
  sg_error_t status = scoped_verification_witness(
      step, graph, flow, commands, reached, opens, open_memo, schedule, visits,
      subjects, &edge, true);
  if (status == SG_OK)
    *owner = edge == UINT16_MAX ? SHELL_FLOW_NO_OWNER
                                : (uint8_t)(edge & ~OPEN_STREAM_INVOKE);
  return status;
}

static SHELL_NONNULL(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12) sg_error_t
    keyed_fresh_witness(const sg_effect_step_t *step,
                        const shell_dep_graph_t *graph,
                        const shell_flow_graph_t *flow,
                        const shell_flow_command_index_t *commands,
                        const shell_flow_point_set_t *reached,
                        freshness_index_t *index,
                        flow_schedule_cache_t *schedule, uint32_t *visits,
                        uint8_t *owner_out, command_subject_index_t *subjects,
                        setup_open_index_t *opens,
                        open_route_index_t *open_memo) {
  unsigned size = flow->point_count;
  if (size > SG_EFFECT_MAX_VISITS - *visits)
    return SG_ERR_TRUNC;
  *visits += size;
  route_keys_t keys;
  route_keys_init(&keys);
  operand_storage_t storage;
  sg_error_t error = SG_OK;
  *owner_out = SHELL_FLOW_NO_OWNER;
  uint8_t witness = SHELL_FLOW_NO_OWNER, first = SHELL_FLOW_NO_OWNER;
  uint8_t observe[SHELL_FLOW_MAX_POINTS] = {0};
  uint8_t barrier[SHELL_FLOW_MAX_POINTS] = {0};
  uint8_t producer[SHELL_DEP_MAX_NODES] = {0};
  uint8_t invalidator[SHELL_DEP_MAX_NODES] = {0};
  const sg_effect_clause_t *writer = step->rule.invalidator;
  bool distinct_writer =
      writer && !same_file_flow_role(writer, &step->rule.second);
  for (uint16_t j = 0; j < commands->invocation_count; ++j) {
    uint16_t at = commands->invocation[j];
    uint8_t owner = flow->points[at].owner;
    uint8_t key = classified_route_key(graph, owner, &step->rule.first, &keys,
                                       &storage, &error, subjects, true);
    if (error != SG_OK)
      return error;
    if (!key)
      continue;
    if (key == ROUTE_KEY_UNRESOLVED) {
      if (step->rule.action == SG_EFFECT_REQUIRE_FRESH_FILE_CAPTURED &&
          has_retained_binding_choices(&graph->nodes[owner], &step->rule.first))
        return verify_binding_choices(step, graph, flow, commands, reached,
                                      opens, open_memo, schedule, visits,
                                      subjects, owner_out);
      witness = owner;
      goto done;
    }
    observe[at] = key;
    if (first == SHELL_FLOW_NO_OWNER)
      first = owner;
  }
  if (!keys.count)
    return SG_OK;

  if (graph->edge_count > SG_EFFECT_MAX_VISITS - *visits)
    return SG_ERR_TRUNC;
  *visits += graph->edge_count;
  uint64_t writes[ROUTE_KEY_PLANES][SHELL_DEP_MAX_NODES] = {{0}};
  if (!keyed_fresh_outputs(graph, commands, index->outputs, &keys, writes)) {
    witness = first;
    goto done;
  }

  for (uint16_t j = 0; j < commands->invocation_count; ++j) {
    uint8_t owner = flow->points[commands->invocation[j]].owner;
    producer[owner] =
        classified_route_key(graph, owner, &step->rule.second, &keys, &storage,
                             &error, subjects, false);
    if (error != SG_OK)
      return error;
    if (distinct_writer) {
      invalidator[owner] = classified_route_key(
          graph, owner, writer, &keys, &storage, &error, subjects, false);
      if (error != SG_OK)
        return error;
    }
  }
  uint16_t missing = route_missing_barrier(flow, commands, observe, producer,
                                           barrier, PRIOR_RAW_SUCCESS);
  if (missing != SHELL_FLOW_NO_POINT) {
    witness = flow->points[missing].owner;
    goto done;
  }

  if (keys.count == 1) {
    shell_flow_point_set_t roots = {0};
    shell_flow_point_insert(&roots, SHELL_FLOW_ENTRY_ID);
    for (uint16_t j = 0; j < commands->setup_count; ++j) {
      uint16_t p = commands->setup[j];
      if (writes[0][flow->points[p].owner])
        shell_flow_point_insert(&roots, p);
    }
    for (uint16_t j = 0; j < commands->invocation_count; ++j) {
      uint16_t p = commands->invocation[j];
      uint8_t owner = flow->points[p].owner;
      if (writes[0][owner] || producer[owner] || invalidator[owner])
        shell_flow_point_insert(&roots, p);
    }
    uint16_t p =
        project_single_key_cut(flow, commands, &roots, observe, barrier,
                               &index->forward, PRIOR_RAW_SUCCESS);
    if (p != SHELL_FLOW_NO_POINT)
      witness = flow->points[p].owner;
    goto done;
  }

  for (unsigned base = 1; base <= keys.count; base += 64u) {
    unsigned lane = (base - 1u) / 64u;
    uint64_t all = shell_flow_label_plane(base, keys.count);
    uint64_t seed[SHELL_FLOW_MAX_POINTS];
    memset(seed, 0, size * sizeof(*seed));
    seed[SHELL_FLOW_ENTRY_ID] = all;
    for (uint16_t j = 0; j < commands->setup_count; ++j) {
      uint16_t p = commands->setup[j];
      seed[p] = writes[lane][flow->points[p].owner] & all;
    }
    for (uint16_t j = 0; j < commands->invocation_count; ++j) {
      uint16_t p = commands->invocation[j];
      uint8_t owner = flow->points[p].owner;
      seed[p] = (writes[lane][owner] & all) |
                route_invalidated_bits(producer[owner], base, all) |
                route_invalidated_bits(invalidator[owner], base, all);
    }
    uint16_t p = route_plane_witness(flow, reached, schedule, seed, observe,
                                     barrier, (uint8_t)base);
    if (p != SHELL_FLOW_NO_POINT) {
      witness = flow->points[p].owner;
      break;
    }
  }
done:
  *owner_out = witness;
  return SG_OK;
}

/* Entry has no available key. A proved successful return restores
 * only its own key. Command-declared resets apply after invocation. */

static SHELL_NONNULL(1, 2, 4, 5, 6, 7, 8, 9, 10, 11, 12) sg_error_t
    keyed_availability_witness(
        const sg_effect_step_t *step, const shell_dep_graph_t *graph,
        const shell_flow_graph_t *flow,
        const shell_flow_command_index_t *commands,
        const shell_flow_point_set_t *reached, flow_schedule_cache_t *schedule,
        forward_cut_memo_t *cache, uint32_t *visits, uint8_t *owner_out,
        command_subject_index_t *subjects, setup_open_index_t *opens,
        open_route_index_t *open_memo) {
  unsigned size = flow ? flow->point_count : graph->node_count;
  if (size > SG_EFFECT_MAX_VISITS - *visits)
    return SG_ERR_TRUNC;
  *visits += size;
  *owner_out = SHELL_FLOW_NO_OWNER;
  route_keys_t keys;
  route_keys_init(&keys);
  operand_storage_t storage;
  sg_error_t error = SG_OK;
  uint8_t observe[SHELL_FLOW_MAX_POINTS];
  uint16_t candidates = flow ? commands->invocation_count : graph->node_count;
  for (uint16_t j = 0; j < candidates; ++j) {
    uint16_t at = flow ? commands->invocation[j] : j;
    uint8_t owner = flow ? flow->points[at].owner : (uint8_t)j;
    bool had_keys = keys.count != 0;
    uint8_t key;
    if (flow) {
      key = classified_route_key(graph, owner, &step->rule.first, &keys,
                                 &storage, &error, subjects, true);
    } else {
      key = route_occurrence(graph, owner, &step->rule.first, &storage, &error,
                             subjects) == FACT_NO
                ? 0
                : ROUTE_KEY_UNRESOLVED;
    }
    if (error != SG_OK)
      return error;
    if (key == ROUTE_KEY_UNRESOLVED) {
      if (flow &&
          has_retained_binding_choices(&graph->nodes[owner], &step->rule.first))
        return verify_binding_choices(step, graph, flow, commands, reached,
                                      opens, open_memo, schedule, visits,
                                      subjects, owner_out);
      *owner_out = owner;
      return SG_OK;
    }
    if (key) {
      if (!had_keys)
        memset(observe, 0, size);
      observe[at] = key;
    }
  }
  if (!keys.count)
    return SG_OK;

  uint8_t producer[SHELL_DEP_MAX_NODES] = {0};
  bool fresh = step->rule.action == SG_EFFECT_REQUIRE_FRESH_KEY;
  uint8_t return_mask = prior_return_mask(step->rule.action);
  /* Both-return selection shares the one invocation projection. A
   * success- or failure-only policy can start from the smaller raw set. */
  bool all = fresh || return_mask == (PRIOR_RAW_SUCCESS | PRIOR_RAW_FAILURE);
  bool only_failure = return_mask == PRIOR_RAW_FAILURE;
  const uint16_t *phases = all            ? commands->invocation
                           : only_failure ? commands->failure
                                          : commands->success;
  uint16_t count_phases = all            ? commands->invocation_count
                          : only_failure ? commands->failure_count
                                         : commands->success_count;
  error = classify_command_phases(graph, flow, phases, &step->rule.second,
                                  &keys, producer, subjects, count_phases);
  if (error != SG_OK)
    return error;
  uint8_t barrier[SHELL_FLOW_MAX_POINTS] = {0};
  uint16_t p = route_missing_barrier(flow, commands, observe, producer, barrier,
                                     return_mask);
  if (p == SHELL_FLOW_NO_POINT) {
    const sg_effect_clause_t *invalidator = step->rule.invalidator;
    /* The producer's attempt already carries this exact role's evidence. */
    if (fresh && invalidator &&
        equal_route_selector(invalidator, &step->rule.second))
      invalidator = NULL;
    command_phase_span_t resets = invocation_or_success_span(
        commands, step->rule.invalidator_requires_success);
    uint16_t changed[SHELL_DEP_MAX_NODES];
    if (invalidator) {
      if (step->rule.invalidator_requires_success) {
        if (resets.count > SG_EFFECT_MAX_VISITS - *visits)
          return SG_ERR_TRUNC;
        *visits += resets.count;
      }
      for (uint16_t j = 0; j < resets.count; ++j) {
        uint8_t owner = flow->points[resets.points[j]].owner;
        if (route_binding_kind(invalidator->kind)) {
          changed[j] = possible_binding_keys(graph, owner, invalidator, &keys,
                                             subjects, &error, false);
        } else if (command_byte_key_kind(invalidator->kind)) {
          changed[j] = possible_command_cover_keys(graph, &graph->nodes[owner],
                                                   invalidator, &keys, &storage,
                                                   &error, subjects, false);
        } else {
          uint8_t label =
              classified_route_key(graph, owner, invalidator, &keys, &storage,
                                   &error, subjects, false);
          changed[j] = label == ROUTE_KEY_UNRESOLVED ? UINT16_MAX : label;
        }
        if (error != SG_OK)
          return error;
      }
    } else {
      resets.count = 0;
    }
    uint16_t possible_producer[SHELL_DEP_MAX_NODES];
    if (fresh) {
      const sg_effect_clause_t *writer = &step->rule.second;
      bool relative = writer->operand_model->route_key_relative_to_invocation;
      for (uint16_t j = 0; j < commands->invocation_count; ++j) {
        uint8_t owner = flow->points[commands->invocation[j]].owner;
        uint8_t key = producer[owner];
        if (key != ROUTE_KEY_UNRESOLVED) {
          possible_producer[j] = key;
        } else if (relative && graph->nodes[owner].cmd.cwd_alternate) {
          if (*visits == SG_EFFECT_MAX_VISITS)
            return SG_ERR_TRUNC;
          ++*visits;
          possible_producer[j] = possible_command_cover_keys(
              graph, &graph->nodes[owner], writer, &keys, &storage, &error,
              subjects, false);
          if (error != SG_OK)
            return error;
        } else {
          possible_producer[j] = UINT16_MAX;
        }
      }
    }
    if (keys.count == 1) {
      shell_flow_point_set_t roots = {0};
      shell_flow_point_insert(&roots, SHELL_FLOW_ENTRY_ID);
      /* The current invocation observes before either declared reset. */
      if (fresh) {
        for (uint16_t j = 0; j < commands->invocation_count; ++j) {
          uint16_t at = commands->invocation[j];
          if (possible_producer[j])
            shell_flow_insert_successors(flow, at, &roots);
        }
      }
      for (uint16_t j = 0; j < resets.count; ++j) {
        uint16_t at = resets.points[j];
        if (changed[j] && !barrier[at])
          shell_flow_insert_successors(flow, at, &roots);
      }
      p = project_single_key_cut(flow, commands, &roots, observe, barrier,
                                 cache, return_mask);
    } else {
      uint64_t seed[SHELL_FLOW_MAX_POINTS];
      for (unsigned base = 1; base <= keys.count; base += 64u) {
        memset(seed, 0, size * sizeof(*seed));
        uint64_t all = shell_flow_label_plane(base, keys.count);
        seed[SHELL_FLOW_ENTRY_ID] = all;
        if (fresh) {
          for (uint16_t j = 0; j < commands->invocation_count; ++j) {
            uint16_t at = commands->invocation[j];
            route_seed_after(
                flow, at, seed,
                route_possible_reset_bits(possible_producer[j], base, all));
          }
        }
        for (uint16_t j = 0; j < resets.count; ++j) {
          uint16_t at = resets.points[j];
          uint64_t stale = route_possible_reset_bits(changed[j], base, all);
          /* A verification at the very same raw return restores its
           * own key, even when that return invalidates other keys. */
          stale &= ~shell_flow_label_bit(barrier[at], base);
          route_seed_after(flow, at, seed, stale);
        }
        p = route_plane_witness(flow, reached, schedule, seed, observe, barrier,
                                (uint8_t)base);
        if (p != SHELL_FLOW_NO_POINT)
          break;
      }
    }
  }
  if (p != SHELL_FLOW_NO_POINT)
    *owner_out = flow->points[p].owner;
  return SG_OK;
}

typedef struct {
  uint64_t present[2][ROUTE_KEY_PLANES];
  bool multiple, opaque[2];
  uint8_t first[2];
} route_exclusion_summary_t;

/* Finite alternatives bound possible identity sets but are never a
 * single known binding unless the common-binding projection says so. */
static SHELL_NONNULL(1, 3, 4, 5, 6) uint16_t
    exclusion_binding_keys(const shell_dep_graph_t *graph, uint8_t owner,
                           const sg_effect_clause_t *selector,
                           route_keys_t *keys,
                           command_subject_index_t *subjects, sg_error_t *error,
                           bool proof_only) {
  if (!proof_only)
    return possible_binding_keys(graph, owner, selector, keys, subjects, error,
                                 true);
  uint8_t key =
      bound_route_key(graph, owner, selector, keys, subjects, error, true);
  return key == ROUTE_KEY_UNRESOLVED ? UINT16_MAX : key;
}

/* Both roles share one lexical key arena, even without phase ordering.
 * Use finite binding sets to exclude equality without a traversal.
 * Preserve the sparse solver for an order-sensitive intersection. */
static SHELL_NONNULL(1, 2, 5, 6, 7, 8) sg_error_t
    collect_key_exclusion(const shell_dep_graph_t *graph,
                          const sg_effect_rule_t *rule,
                          const shell_flow_graph_t *flow,
                          const shell_flow_command_index_t *commands,
                          command_subject_index_t *subjects, route_keys_t *keys,
                          uint8_t (*labels)[SHELL_FLOW_MAX_POINTS],
                          route_exclusion_summary_t *summary,
                          const shell_flow_point_set_t *completion_live) {
  const sg_effect_clause_t *role[] = {&rule->first, &rule->second};
  bool by_command = command_route_exclusion(rule->action);
  bool proof_only = route_exclusion_proof_only(rule->action);
  operand_storage_t storage;
  sg_error_t error = SG_OK;
  summary->first[0] = summary->first[1] = SHELL_FLOW_NO_OWNER;
  uint16_t count = flow ? commands->invocation_count : graph->node_count;
  for (uint16_t j = 0; j < count; ++j) {
    uint16_t at = flow ? commands->invocation[j] : j;
    if (completion_live && !shell_flow_point_contains(completion_live, at))
      continue;
    uint8_t owner = flow ? flow->points[at].owner : (uint8_t)j;
    for (unsigned r = 0; r < 2; ++r) {
      uint16_t possible;
      if (route_binding_kind(role[r]->kind)) {
        possible = exclusion_binding_keys(graph, owner, role[r], keys, subjects,
                                          &error, proof_only);
      } else if (!proof_only && command_byte_key_kind(role[r]->kind) &&
                 role[r]->operand_model->route_key_relative_to_invocation) {
        possible =
            possible_command_cover_keys(graph, &graph->nodes[owner], role[r],
                                        keys, &storage, &error, subjects, true);
      } else {
        /* A command class has no per-operand key. One label represents any
         * possible member and uses the existing singleton cut fast path. */
        uint8_t key =
            by_command ? route_occurrence(graph, owner, role[r], &storage,
                                          &error, subjects) >=
                             (proof_only ? FACT_YES : FACT_UNKNOWN)
            : role[r]->kind == SG_EFFECT_COMMAND_FILE_OPERAND
                ? classified_operand_route_key(graph, owner, role[r], keys,
                                               &storage, &error, subjects, true,
                                               true)
                : classified_route_key(graph, owner, role[r], keys, &storage,
                                       &error, subjects, true);
        possible = key == ROUTE_KEY_UNRESOLVED ? UINT16_MAX : key;
      }
      if (error != SG_OK)
        return error;
      if (!possible || (proof_only && possible > UINT8_MAX))
        continue;
      if (summary->first[r] == SHELL_FLOW_NO_OWNER)
        summary->first[r] = owner;
      summary->opaque[r] |= possible == UINT16_MAX;
      summary->multiple |= possible != UINT16_MAX && (possible >> 8) != 0;
      labels[r][at] = possible >> 8 ? ROUTE_KEY_UNRESOLVED : (uint8_t)possible;
      if (possible == UINT16_MAX)
        continue;
      do {
        uint8_t key = (uint8_t)possible;
        unsigned lane = (key - 1u) / 64u;
        summary->present[r][lane] |= shell_flow_label_bit(key, 1u + 64u * lane);
        possible >>= 8;
      } while (possible);
    }
  }
  return SG_OK;
}

/* Filter each role by one key, or use zero to accept every nonzero
 * selection. Seed after, not at, a source invocation. */
static SHELL_NONNULL(1, 2, 3, 4, 5) uint16_t
    shared_single_key(const shell_flow_graph_t *flow,
                      const shell_flow_command_index_t *commands,
                      const uint8_t *before, const uint8_t *after,
                      forward_cut_memo_t *cache, uint8_t before_key,
                      uint8_t after_key) {
  shell_flow_point_set_t roots = {0}, targets = {0}, cuts = {0};
  bool has_roots = false, has_targets = false;
  for (uint16_t j = 0; j < commands->invocation_count; ++j) {
    uint16_t at = commands->invocation[j];
    if (before_key ? before[at] == before_key : before[at] != 0) {
      shell_flow_insert_successors(flow, at, &roots);
      has_roots |= flow->points[at].successor_count != 0;
    }
    if (after_key ? after[at] == after_key : after[at] != 0) {
      shell_flow_point_insert(&targets, at);
      has_targets = true;
    }
  }
  if (!has_roots || !has_targets)
    return SHELL_FLOW_NO_POINT;
  return forward_cut_witness(flow, &roots, &cuts, &targets, cache);
}

/* Exact labels never combine across alternatives unless a continuation
 * reaches the second role. Process only planes shared by both roles. */
static SHELL_NONNULL(1, 2, 3, 4, 5, 6, 7) uint16_t
    shared_exact_key(const shell_flow_graph_t *flow,
                     const shell_flow_command_index_t *commands,
                     const shell_flow_point_set_t *reached,
                     flow_schedule_cache_t *schedule, const uint8_t *before,
                     const uint8_t *after, forward_cut_memo_t *cache,
                     const uint64_t *shared) {
  uint64_t seed[SHELL_FLOW_MAX_POINTS];
  uint8_t observe[SHELL_FLOW_MAX_POINTS];
  uint8_t barrier[SHELL_FLOW_MAX_POINTS] = {0};
  for (unsigned lane = 0; lane < ROUTE_KEY_PLANES; ++lane) {
    unsigned base = 1u + 64u * lane;
    uint64_t common = shared[lane];
    if (!common)
      continue;
    if (!(common & (common - 1u))) {
      uint8_t key = (uint8_t)(base + shell_ctz64(common));
      uint16_t witness =
          shared_single_key(flow, commands, before, after, cache, key, key);
      if (witness != SHELL_FLOW_NO_POINT)
        return witness;
      continue;
    }
    memset(seed, 0, flow->point_count * sizeof(*seed));
    memset(observe, 0, flow->point_count);
    for (uint16_t j = 0; j < commands->invocation_count; ++j) {
      uint16_t at = commands->invocation[j];
      uint64_t bit = shell_flow_label_bit(before[at], base) & common;
      if (bit)
        route_seed_after(flow, at, seed, bit);
      if (shell_flow_label_bit(after[at], base) & common)
        observe[at] = after[at];
    }
    uint16_t witness = route_plane_witness(flow, reached, schedule, seed,
                                           observe, barrier, (uint8_t)base);
    if (witness != SHELL_FLOW_NO_POINT)
      return witness;
  }
  return SHELL_FLOW_NO_POINT;
}

/* Without a certified CFG the retained graph can only exclude an absent
 * role; it cannot prove that possible invocations do not share a route. */
static SHELL_NONNULL(1, 2, 3, 4) sg_error_t
    unmodeled_command_class_exclusion(const shell_dep_graph_t *graph,
                                      const sg_effect_rule_t *rule,
                                      command_subject_index_t *subjects,
                                      uint8_t *owner_out) {
  const sg_effect_clause_t *role[] = {&rule->first, &rule->second};
  operand_storage_t storage;
  sg_error_t error = SG_OK;
  for (unsigned r = 0; r < 2; ++r) {
    uint16_t i = 0;
    for (; i < graph->node_count; ++i) {
      fact_truth_t match = route_occurrence(graph, (uint8_t)i, role[r],
                                            &storage, &error, subjects);
      if (error != SG_OK)
        return error;
      if (match != FACT_NO)
        break;
    }
    if (i == graph->node_count)
      return SG_OK;
    if (r)
      *owner_out = (uint8_t)i;
  }
  return SG_OK;
}

typedef struct {
  uint16_t offsets[SHELL_FLOW_MAX_POINTS + 1u];
  uint8_t keys[2u * SHELL_DEP_MAX_NODES];
  uint8_t presence[SHELL_FLOW_MAX_POINTS];
  uint64_t known[ROUTE_KEY_PLANES];
  uint16_t used;
  uint8_t first_owner;
  bool opaque;
} batch_role_stream_t;

static SHELL_NONNULL(1) void batch_role_push(batch_role_stream_t *stream,
                                             uint8_t key) {
  if (!key)
    key = ROUTE_KEY_UNRESOLVED;
  stream->keys[stream->used++] = key;
  if (key == ROUTE_KEY_UNRESOLVED) {
    stream->opaque = true;
  } else {
    unsigned lane = (key - 1u) / 64u;
    stream->known[lane] |= shell_flow_label_bit(key, 1u + 64u * lane);
  }
}

/* One shared lexical key arena labels both roles. Multiple exact fields
 * remain distinct within a point; an unproved field is tracked separately
 * and cannot fabricate a definite identity. */
static SHELL_NONNULL(1, 4, 5, 6, 7) sg_error_t project_batch_exclusion_role(
    const shell_dep_graph_t *graph, const shell_flow_graph_t *flow,
    const shell_flow_command_index_t *commands,
    const sg_effect_clause_t *selector, command_subject_index_t *subjects,
    route_keys_t *keys, batch_role_stream_t *stream, bool proof_only,
    const shell_flow_point_set_t *completion_live) {
  stream->used = 0;
  stream->opaque = false;
  stream->first_owner = SHELL_FLOW_NO_OWNER;
  memset(stream->known, 0, sizeof stream->known);
  unsigned count = flow ? flow->point_count : graph->node_count;
  memset(stream->presence, 0, count);
  uint16_t cursor = 0;
  operand_storage_t storage;
  sg_error_t error = SG_OK;
  for (uint16_t at = 0; at < count; ++at) {
    uint16_t start = stream->used;
    stream->offsets[at] = start;
    if (flow && (cursor == commands->invocation_count ||
                 commands->invocation[cursor] != at))
      continue;
    ++cursor;
    if (completion_live && !shell_flow_point_contains(completion_live, at))
      continue;
    uint8_t owner = flow ? flow->points[at].owner : (uint8_t)at;
    const shell_dep_node_t *node = &graph->nodes[owner];
    if (selector->kind == SG_EFFECT_COMMAND_FILE_TAIL) {
      unsigned char argv[EFFECT_ARGV_CAPACITY];
      path_tail_t tail;
      fact_truth_t subject = select_file_tail(
          node, selector, &storage, subjects, argv, &tail, &error, NULL);
      if (error != SG_OK)
        return error;
      if (subject == FACT_UNKNOWN && !proof_only) {
        if (stream->used == sizeof stream->keys)
          return SG_ERR_TRUNC;
        batch_role_push(stream, ROUTE_KEY_UNRESOLVED);
      } else if (subject == FACT_YES) {
        shell_dep_doc_t doc;
        fact_truth_t field;
        while ((field = path_tail_next(&tail, &node->cmd, &doc)) != FACT_NO) {
          uint8_t key =
              field == FACT_YES
                  ? classified_file_target(graph, &doc, keys, true, true)
                  : ROUTE_KEY_UNRESOLVED;
          if (proof_only && (!key || key == ROUTE_KEY_UNRESOLVED))
            continue;
          if (stream->used == sizeof stream->keys)
            return SG_ERR_TRUNC;
          batch_role_push(stream, key);
        }
      }
    } else {
      uint16_t labels;
      if (route_binding_kind(selector->kind))
        labels = exclusion_binding_keys(graph, owner, selector, keys, subjects,
                                        &error, proof_only);
      else if (!proof_only && command_byte_key_kind(selector->kind))
        labels = possible_command_cover_keys(graph, node, selector, keys,
                                             &storage, &error, subjects, true);
      else {
        uint8_t key =
            classified_operand_route_key(graph, owner, selector, keys, &storage,
                                         &error, subjects, true, true);
        labels = key == ROUTE_KEY_UNRESOLVED ? UINT16_MAX : key;
      }
      if (error != SG_OK)
        return error;
      if (labels == UINT16_MAX) {
        if (proof_only)
          continue;
        labels = ROUTE_KEY_UNRESOLVED;
      }
      for (; labels; labels >>= 8) {
        if (stream->used == sizeof stream->keys)
          return SG_ERR_TRUNC;
        batch_role_push(stream, (uint8_t)labels);
      }
    }
    if (stream->used != start) {
      if (stream->first_owner == SHELL_FLOW_NO_OWNER)
        stream->first_owner = owner;
      stream->presence[at] = 1;
      for (uint16_t j = start; j < stream->used; ++j)
        if (stream->keys[j] == ROUTE_KEY_UNRESOLVED) {
          stream->presence[at] = ROUTE_KEY_UNRESOLVED;
          break;
        }
    }
  }
  stream->offsets[count] = stream->used;
  return SG_OK;
}

static SHELL_NONNULL(1) bool batch_role_has_key(const batch_role_stream_t *role,
                                                uint16_t at, uint8_t key) {
  uint16_t first = role->offsets[at];
  uint16_t end = role->offsets[at + 1u];
  return end != first && memchr(role->keys + first, key, end - first);
}

/* A single shared identity needs only the common cut query, even when
 * each role contains many nonoverlapping fields. No sparse schedule or
 * per-point masks need to be initialized for this case. */
static SHELL_NONNULL(1, 2, 3, 4, 5) uint16_t
    batch_shared_single_key(const shell_flow_graph_t *flow,
                            const shell_flow_command_index_t *commands,
                            const batch_role_stream_t *before,
                            const batch_role_stream_t *after,
                            forward_cut_memo_t *cache, uint8_t key) {
  shell_flow_point_set_t roots = {0}, targets = {0}, cuts = {0};
  bool any_roots = false;
  for (uint16_t j = 0; j < commands->invocation_count; ++j) {
    uint16_t at = commands->invocation[j];
    if (batch_role_has_key(before, at, key)) {
      shell_flow_insert_successors(flow, at, &roots);
      any_roots |= flow->points[at].successor_count != 0;
    }
    if (batch_role_has_key(after, at, key))
      shell_flow_point_insert(&targets, at);
  }
  return any_roots ? forward_cut_witness(flow, &roots, &cuts, &targets, cache)
                   : SHELL_FLOW_NO_POINT;
}

/* Sparse observations exist exclusively in the sorted invocation span.
 * Search row ends to resolve a witnessed observation, skipping empty rows. */
static SHELL_NONNULL(1, 2) uint16_t
    batch_observation_point(const shell_flow_command_index_t *commands,
                            const batch_role_stream_t *role, uint16_t found) {
  uint16_t first = 0, last = commands->invocation_count;
  while (first < last) {
    uint16_t mid = first + (last - first) / 2u;
    uint16_t at = commands->invocation[mid];
    if (role->offsets[at + 1u] <= found)
      first = mid + 1u;
    else
      last = mid;
  }
  return commands->invocation[first];
}

static SHELL_NONNULL(1, 2, 3, 4, 5, 6, 7) uint16_t batch_shared_key(
    const shell_flow_graph_t *flow, const shell_flow_command_index_t *commands,
    const shell_flow_point_set_t *reached, flow_schedule_cache_t *schedule,
    const batch_role_stream_t *before, const batch_role_stream_t *after,
    forward_cut_memo_t *cache) {
  uint64_t seeds[SHELL_FLOW_MAX_POINTS], clear[SHELL_FLOW_MAX_POINTS] = {0};
  for (unsigned lane = 0; lane < ROUTE_KEY_PLANES; ++lane) {
    unsigned base = 1u + 64u * lane;
    uint64_t common = before->known[lane] & after->known[lane];
    if (!common)
      continue;
    if (!(common & (common - 1u))) {
      uint16_t found =
          batch_shared_single_key(flow, commands, before, after, cache,
                                  (uint8_t)(base + shell_ctz64(common)));
      if (found != SHELL_FLOW_NO_POINT)
        return found;
      continue;
    }
    memset(seeds, 0, flow->point_count * sizeof(*seeds));
    for (uint16_t j = 0; j < commands->invocation_count; ++j) {
      uint16_t at = commands->invocation[j];
      uint64_t keys = 0;
      for (uint16_t k = before->offsets[at]; k < before->offsets[at + 1u]; ++k)
        if (before->keys[k] != ROUTE_KEY_UNRESOLVED)
          keys |= shell_flow_label_bit(before->keys[k], base);
      route_seed_after(flow, at, seeds, keys & common);
    }
    ensure_flow_schedule(flow, reached, schedule);
    uint16_t found = shell_flow_sparse_mask_barrier(
        flow, &schedule->value, seeds, after->offsets, after->keys, clear,
        (uint8_t)base);
    if (found != SHELL_FLOW_NO_POINT)
      return batch_observation_point(commands, after, found);
  }
  return SHELL_FLOW_NO_POINT;
}

static SHELL_NONNULL(1, 2, 6, 7, 8, 9, 10) sg_error_t batch_exclusion_witness(
    const sg_effect_step_t *step, const shell_dep_graph_t *graph,
    const shell_flow_graph_t *flow, const shell_flow_command_index_t *commands,
    const shell_flow_point_set_t *reached, flow_schedule_cache_t *schedule,
    forward_cut_memo_t *cache, uint32_t *visits, uint8_t *owner_out,
    command_subject_index_t *subjects,
    const shell_flow_point_set_t *completion_live) {
  unsigned charge = 2u * (flow ? flow->point_count : graph->node_count) +
                    4u * SHELL_DEP_MAX_NODES;
  if (charge > SG_EFFECT_MAX_VISITS - *visits)
    return SG_ERR_TRUNC;
  *visits += charge;
  *owner_out = SHELL_FLOW_NO_OWNER;
  route_keys_t keys;
  route_keys_init(&keys);
  batch_role_stream_t roles[2];
  bool proof_only = route_exclusion_proof_only(step->rule.action);
  sg_error_t error = project_batch_exclusion_role(
      graph, flow, commands, &step->rule.first, subjects, &keys, &roles[0],
      proof_only, completion_live);
  if (error != SG_OK || !roles[0].used)
    return error;
  error = project_batch_exclusion_role(graph, flow, commands,
                                       &step->rule.second, subjects, &keys,
                                       &roles[1], proof_only, completion_live);
  if (error != SG_OK || !roles[1].used)
    return error;
  if (!flow) {
    bool overlap = roles[0].opaque || roles[1].opaque;
    for (unsigned lane = 0; lane < ROUTE_KEY_PLANES; ++lane)
      overlap |= (roles[0].known[lane] & roles[1].known[lane]) != 0;
    if (overlap)
      *owner_out = roles[1].first_owner;
    return SG_OK;
  }
  for (unsigned i = 0; i < 2; ++i) {
    const batch_role_stream_t *before = &roles[i], *after = &roles[1u - i];
    uint16_t found = SHELL_FLOW_NO_POINT;
    if (before->opaque)
      found =
          shared_single_key(flow, commands, before->presence, after->presence,
                            cache, ROUTE_KEY_UNRESOLVED, 0);
    if (found == SHELL_FLOW_NO_POINT && after->opaque)
      found =
          shared_single_key(flow, commands, before->presence, after->presence,
                            cache, 0, ROUTE_KEY_UNRESOLVED);
    if (found == SHELL_FLOW_NO_POINT)
      found = batch_shared_key(flow, commands, reached, schedule, before, after,
                               cache);
    if (found != SHELL_FLOW_NO_POINT) {
      *owner_out = flow->points[found].owner;
      break;
    }
  }
  return SG_OK;
}

static SHELL_NONNULL(1, 2, 4, 5, 6, 7, 8, 9, 10) sg_error_t shared_key_witness(
    const sg_effect_step_t *step, const shell_dep_graph_t *graph,
    const shell_flow_graph_t *flow, const shell_flow_command_index_t *commands,
    const shell_flow_point_set_t *reached, flow_schedule_cache_t *schedule,
    forward_cut_memo_t *cache, uint32_t *visits, uint8_t *owner_out,
    command_subject_index_t *subjects,
    const shell_flow_point_set_t *completion_live) {
  *owner_out = SHELL_FLOW_NO_OWNER;
  if (!flow && route_exclusion_proof_only(step->rule.action))
    return SG_OK;
  if (step->rule.first.kind == SG_EFFECT_COMMAND_FILE_TAIL ||
      step->rule.second.kind == SG_EFFECT_COMMAND_FILE_TAIL)
    return batch_exclusion_witness(step, graph, flow, commands, reached,
                                   schedule, cache, visits, owner_out, subjects,
                                   completion_live);
  unsigned scan = flow ? flow->point_count : graph->node_count;
  if (2u * scan > SG_EFFECT_MAX_VISITS - *visits)
    return SG_ERR_TRUNC;
  *visits += 2u * scan;
  /* A command class has no per-occurrence key to separate the roles.
   * For all key-based exclusions, keep exact byte or lexical identities
   * even when a CFG is unavailable. Disjoint represented key sets cannot
   * share an identity in any execution order; an opaque key can still
   * coincide with any selected key, so overlap only yields UNKNOWN. */
  if (!flow && command_route_exclusion(step->rule.action))
    return unmodeled_command_class_exclusion(graph, &step->rule, subjects,
                                             owner_out);
  route_keys_t keys;
  route_keys_init(&keys);
  uint8_t labels[2][SHELL_FLOW_MAX_POINTS] = {{0}};
  route_exclusion_summary_t summary = {0};
  sg_error_t error =
      collect_key_exclusion(graph, &step->rule, flow, commands, subjects, &keys,
                            labels, &summary, completion_live);
  if (error != SG_OK)
    return error;
  if (summary.first[0] == SHELL_FLOW_NO_OWNER ||
      summary.first[1] == SHELL_FLOW_NO_OWNER)
    return SG_OK;
  uint64_t shared[ROUTE_KEY_PLANES];
  bool overlap = summary.opaque[0] || summary.opaque[1];
  for (unsigned lane = 0; lane < ROUTE_KEY_PLANES; ++lane) {
    shared[lane] = summary.present[0][lane] & summary.present[1][lane];
    overlap |= shared[lane] != 0;
  }
  if (!overlap)
    return SG_OK;
  if (!flow) {
    *owner_out = summary.first[1];
    return SG_OK;
  }
  if (summary.multiple)
    return batch_exclusion_witness(step, graph, flow, commands, reached,
                                   schedule, cache, visits, owner_out, subjects,
                                   completion_live);
  for (unsigned r = 0; r < 2; ++r) {
    unsigned other = 1u - r;
    uint16_t witness = SHELL_FLOW_NO_POINT;
    if (summary.opaque[r])
      witness = shared_single_key(flow, commands, labels[r], labels[other],
                                  cache, ROUTE_KEY_UNRESOLVED, 0);
    if (witness == SHELL_FLOW_NO_POINT && summary.opaque[other])
      witness = shared_single_key(flow, commands, labels[r], labels[other],
                                  cache, 0, ROUTE_KEY_UNRESOLVED);
    if (witness == SHELL_FLOW_NO_POINT)
      witness = shared_exact_key(flow, commands, reached, schedule, labels[r],
                                 labels[other], cache, shared);
    if (witness != SHELL_FLOW_NO_POINT) {
      *owner_out = flow->points[witness].owner;
      break;
    }
  }
  return SG_OK;
}

typedef struct {
  const sg_effect_rule_t *rule;
  uint16_t spent;
  uint8_t owner;
} keyed_route_result_t;

typedef struct {
  keyed_route_result_t slot[2];
  bool most_recent;
} keyed_route_memo_t;

static SHELL_NONNULL(1,
                     2) bool same_keyed_route_rule(const sg_effect_rule_t *a,
                                                   const sg_effect_rule_t *b) {
  return a->action == b->action &&
         a->invalidator_requires_success == b->invalidator_requires_success &&
         a->route_conflict_exits == b->route_conflict_exits &&
         equal_route_selector(&a->first, &b->first) &&
         equal_route_selector(&a->second, &b->second) &&
         equal_optional_route_selector(a->invalidator, b->invalidator);
}

static SHELL_NONNULL(1, 2, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14) sg_error_t
    eval_keyed_route(const sg_effect_step_t *step,
                     const shell_dep_graph_t *graph,
                     const shell_flow_graph_t *flow,
                     const shell_flow_command_index_t *commands,
                     const shell_flow_point_set_t *reached,
                     freshness_index_t *index, flow_schedule_cache_t *schedule,
                     keyed_route_memo_t *memo, uint32_t *visits,
                     sg_effect_result_t *best, int *rank,
                     command_subject_index_t *subjects,
                     setup_open_index_t *opens, open_route_index_t *open_memo,
                     const shell_flow_point_set_t *completion_live) {
  uint8_t witness;
  /* Retain the two most recent proofs, so alternating admit/deny scopes or
   * terminal phases avoid reconstructing byte keys and traversing flow.
   * Each hit still pays its logical proof cost, and uses this rule's ID. */
  unsigned slot = memo->most_recent;
  if (!memo->slot[slot].rule ||
      !same_keyed_route_rule(memo->slot[slot].rule, &step->rule))
    slot ^= 1u;
  keyed_route_result_t *result = &memo->slot[slot];
  if (result->rule && same_keyed_route_rule(result->rule, &step->rule)) {
    if (result->spent > SG_EFFECT_MAX_VISITS - *visits)
      return SG_ERR_TRUNC;
    *visits += result->spent;
    witness = result->owner;
    memo->most_recent = slot != 0;
  } else {
    uint32_t before = *visits;
    sg_error_t error;
    switch (step->rule.action) {
    case SG_EFFECT_REQUIRE_NO_SHARED_KEY_ROUTE:
    case SG_EFFECT_REQUIRE_DISJOINT_COMMAND_ROUTES:
    case SG_EFFECT_DENY_IF_SHARED_COMMAND_ROUTE:
    case SG_EFFECT_DENY_IF_SHARED_KEY_ROUTE:
      error = shared_key_witness(step, graph, flow, commands, reached, schedule,
                                 &index->forward, visits, &witness, subjects,
                                 completion_live);
      break;
    case SG_EFFECT_REQUIRE_FRESH_FILE:
    case SG_EFFECT_REQUIRE_FRESH_FILE_CAPTURED:
      if (launch_input_binding_kind(step->rule.first.kind) ||
          auxiliary_route_binding_kind(step->rule.first.kind)) {
        witness = SHELL_FLOW_NO_OWNER;
        if (!flow || !graph->output_opens_captured)
          error = unmodeled_key_subject(graph, &step->rule.first, subjects,
                                        &witness);
        else
          error = keyed_fresh_witness(step, graph, flow, commands, reached,
                                      index, schedule, visits, &witness,
                                      subjects, opens, open_memo);
      } else if (!flow || step->rule.first.path ||
                 (step->rule.action == SG_EFFECT_REQUIRE_FRESH_FILE_CAPTURED &&
                  !graph->output_opens_captured))
        error = fresh_file_witness(step, graph, flow, commands, index, visits,
                                   &witness, subjects);
      else
        error = keyed_fresh_witness(step, graph, flow, commands, reached, index,
                                    schedule, visits, &witness, subjects, opens,
                                    open_memo);
      break;
    default:
      error = keyed_availability_witness(step, graph, flow, commands, reached,
                                         schedule, &index->forward, visits,
                                         &witness, subjects, opens, open_memo);
      break;
    }
    if (error != SG_OK)
      return error;
    *result = (keyed_route_result_t){&step->rule, (uint16_t)(*visits - before),
                                     witness};
    memo->most_recent = slot != 0;
  }
  if (witness != SHELL_FLOW_NO_OWNER) {
    fact_truth_t grade =
        route_exclusion_proof_only(step->rule.action) ? FACT_YES : FACT_UNKNOWN;
    consider(best, rank, step, grade, UINT32_MAX, UINT32_MAX, witness,
             UINT32_MAX);
  }
  return SG_OK;
}

/* The passive witness belongs to the stage's setup, not to an invocation
 * or to any one failed open. Join its possible/proved status with the
 * selected original pathname using the normal setup census. */
static SHELL_NONNULL(1, 2, 4, 5, 6, 7, 8) sg_error_t
    eval_passive_pipe_open(const sg_effect_step_t *step,
                           const shell_dep_graph_t *graph,
                           const shell_flow_command_index_t *phases,
                           const shell_flow_owner_set_t *owners,
                           setup_open_index_t *opens, uint32_t *visits,
                           sg_effect_result_t *best, int *rank) {
  const sg_effect_clause_t *clause = &step->rule.first;
  bool proof_only =
      step->rule.action == SG_EFFECT_DENY_IF_PIPE_SETUP_FAILURE_MASKED;
  uint8_t first = shell_flow_owner_next(owners, 0);
  if (first == SHELL_FLOW_NO_OWNER)
    return SG_OK;
  uint8_t requested = open_budget_captures(clause);
  uint8_t available =
      requested &
      ((graph->input_opens_captured ? SG_CAPTURE_INPUT_OPENS : 0u) |
       (graph->output_opens_captured ? SG_CAPTURE_OUTPUT_OPENS : 0u));
  if (available) {
    if (graph->edge_count > SG_EFFECT_MAX_VISITS - *visits)
      return SG_ERR_TRUNC;
    *visits += graph->edge_count;
    if (available & SG_CAPTURE_INPUT_OPENS)
      index_input_opens(graph, phases, opens);
    else
      index_setup_opens(graph, phases, opens);
    prepare_open_scope(opens, clause);
    uint16_t modes = clause->path_open_modes;
    for (unsigned input = 0; input < 2; ++input) {
      if (!(available &
            (input ? SG_CAPTURE_INPUT_OPENS : SG_CAPTURE_OUTPUT_OPENS)))
        continue;
      uint16_t start = input ? opens->count : 0;
      uint16_t end = input ? start + opens->input_count : opens->count;
      for (uint16_t slot = start; slot < end; ++slot) {
        uint16_t i = opens->edges[slot];
        const shell_dep_edge_t *edge = &graph->edges[i];
        uint8_t owner = (uint8_t)(input ? edge->to : edge->from);
        if (!shell_flow_owner_contains(owners, owner))
          continue;
        uint32_t doc = input ? edge->from : edge->to;
        fact_truth_t mode = original_open_mode_grade(
            graph->nodes[doc].doc.path_open_mode, modes);
        if (mode == FACT_NO)
          continue;
        fact_truth_t match =
            input ? cached_open_document(graph, opens, clause, doc, NULL)
                  : setup_open_matches(graph, opens, clause, slot, NULL);
        if (match == FACT_NO ||
            (proof_only &&
             (match != FACT_YES || opens->phase_truth[slot] != FACT_YES ||
              mode != FACT_YES)))
          continue;
        consider(best, rank, step, proof_only ? FACT_YES : FACT_UNKNOWN, i,
                 UINT32_MAX, owner, UINT32_MAX);
        return SG_OK;
      }
    }
  }
  /* A missing direction does not hide a proved witness in the other.
   * For a requirement, it also cannot establish that the selector misses. */
  if (!proof_only && requested != available)
    consider(best, rank, step, FACT_UNKNOWN, UINT32_MAX, UINT32_MAX, first,
             UINT32_MAX);
  return SG_OK;
}

static SHELL_NONNULL(1, 2) void passive_pipe_open_candidates(
    const shell_dep_graph_t *graph, shell_flow_pipeline_masking_t *out) {
  *out = (shell_flow_pipeline_masking_t){0};
  for (uint32_t i = 0; i < graph->node_count; ++i) {
    const shell_dep_node_t *node = &graph->nodes[i];
    if (node->type == SHELL_NODE_CMD && node->cmd.has_redirections &&
        node->cmd.status_pipeline != SHELL_DEP_PIPE_STATUS_NONE &&
        (node->cmd.kind != SHELL_COMMAND_SIMPLE ||
         node->cmd.status_redirect_only))
      shell_flow_owner_insert(&out->possible, (uint8_t)i);
  }
}

/* Keep one witness per passive body kind and confidence. This is a
 * policy projection of Shellsplit's owned phase facts, not a rescan
 * of script syntax. An uncertified pipeline only supplies possibility. */
typedef struct {
  uint8_t owner[2][2]; /* [arithmetic][proved] */
} passive_body_witness_t;

static SHELL_NONNULL(1, 4) void build_passive_body_witnesses(
    const shell_dep_graph_t *graph, const shell_flow_graph_t *flow,
    const shell_flow_point_set_t *reached, passive_body_witness_t *out) {
  memset(out, SHELL_FLOW_NO_OWNER, sizeof *out);
  shell_flow_pipeline_masking_t grade;
  if (flow)
    shell_flow_pipeline_passive_body_masking_build(graph, flow, reached,
                                                   &grade);
  for (uint32_t i = 0; i < graph->node_count; ++i) {
    const shell_dep_node_t *node = &graph->nodes[i];
    if (node->type != SHELL_NODE_CMD ||
        (node->cmd.kind != SHELL_COMMAND_ARITHMETIC &&
         node->cmd.kind != SHELL_COMMAND_CONDITIONAL) ||
        node->cmd.status_pipeline == SHELL_DEP_PIPE_STATUS_NONE)
      continue;
    bool arithmetic = node->cmd.kind == SHELL_COMMAND_ARITHMETIC;
    if (out->owner[arithmetic][0] == SHELL_FLOW_NO_OWNER &&
        (!flow || shell_flow_owner_contains(&grade.possible, (uint8_t)i)))
      out->owner[arithmetic][0] = (uint8_t)i;
    if (flow && out->owner[arithmetic][1] == SHELL_FLOW_NO_OWNER &&
        shell_flow_owner_contains(&grade.proved, (uint8_t)i))
      out->owner[arithmetic][1] = (uint8_t)i;
  }
}

typedef struct {
  const sg_effect_clause_t *clause;
  uint8_t owners[SHELL_DEP_MAX_NODES];
} pipeline_open_scope_row_t;

/* Both roles may borrow a row during one pair evaluation. Updating the
 * least recently used slot never overwrites the just-selected first role. */
typedef struct {
  pipeline_open_scope_row_t row[2];
  bool recent;
} pipeline_open_scope_memo_t;

/* One existential owner grade per selector, from the shared original
 * open census. Input/output aliases cannot create extra stage witnesses. */
static SHELL_NONNULL(1, 2, 4, 5, 6, 7) sg_error_t pipeline_redirect_scope(
    const shell_dep_graph_t *graph, const sg_effect_clause_t *clause,
    const shell_flow_command_index_t *phases, setup_open_index_t *opens,
    uint32_t *visits, pipeline_open_scope_memo_t *memo, const uint8_t **out) {
  uint8_t requested = open_budget_captures(clause);
  uint8_t available =
      requested &
      ((graph->input_opens_captured ? SG_CAPTURE_INPUT_OPENS : 0u) |
       (graph->output_opens_captured ? SG_CAPTURE_OUTPUT_OPENS : 0u));
  /* A reused projection costs the same logical visits, so caching does
   * not alter the truncation boundary. */
  if (available) {
    if (graph->edge_count > SG_EFFECT_MAX_VISITS - *visits)
      return SG_ERR_TRUNC;
    *visits += graph->edge_count;
  }
  unsigned slot = memo->recent;
  if (!memo->row[slot].clause ||
      !same_pipeline_open_scope(memo->row[slot].clause, clause))
    slot ^= 1u;
  pipeline_open_scope_row_t *row = &memo->row[slot];
  if (row->clause && same_pipeline_open_scope(row->clause, clause)) {
    memo->recent = slot;
    *out = row->owners;
    return SG_OK;
  }
  slot = memo->recent ^ 1u;
  memo->recent = slot;
  row = &memo->row[slot];
  row->clause = clause;
  uint8_t *by_owner = row->owners;
  *out = by_owner;
  memset(by_owner, available == requested ? FACT_NO : FACT_UNKNOWN,
         graph->node_count);
  if (!available)
    return SG_OK;
  if (available & SG_CAPTURE_INPUT_OPENS)
    index_input_opens(graph, phases, opens);
  else
    index_setup_opens(graph, phases, opens);
  prepare_open_scope(opens, clause);
  for (unsigned input = 0; input < 2; ++input) {
    if (!(available &
          (input ? SG_CAPTURE_INPUT_OPENS : SG_CAPTURE_OUTPUT_OPENS)))
      continue;
    uint16_t start = input ? opens->count : 0;
    uint16_t end = input ? start + opens->input_count : opens->count;
    for (uint16_t slot = start; slot < end; ++slot) {
      const shell_dep_edge_t *edge = &graph->edges[opens->edges[slot]];
      uint32_t owner = input ? edge->to : edge->from;
      uint32_t doc = input ? edge->from : edge->to;
      if (by_owner[owner] == FACT_YES)
        continue;
      fact_truth_t grade = original_open_mode_grade(
          graph->nodes[doc].doc.path_open_mode, clause->path_open_modes);
      if (clause->pipeline_open_descriptor_plus_one) {
        uint32_t fd = input ? edge->target_fd : edge->source_fd;
        fact_truth_t descriptor =
            fd > SHELL_DEP_FD_MAX ? FACT_UNKNOWN
            : fd + 1u == clause->pipeline_open_descriptor_plus_one ? FACT_YES
                                                                   : FACT_NO;
        if (descriptor < grade)
          grade = descriptor;
      }
      if (grade == FACT_NO)
        continue;
      fact_truth_t path = cached_open_document(graph, opens, clause, doc, NULL);
      if (path < grade)
        grade = path;
      if (opens->phase_truth[slot] < grade)
        grade = opens->phase_truth[slot];
      if (by_owner[owner] < grade)
        by_owner[owner] = grade;
    }
  }
  return SG_OK;
}

static SHELL_NONNULL(1, 2, 4, 5) fact_truth_t
    pipeline_open_subject(const shell_dep_node_t *node,
                          const sg_effect_clause_t *clause, fact_truth_t scope,
                          command_subject_index_t *subjects,
                          sg_error_t *error) {
  const shell_dep_cmd_t *cmd = &node->cmd;
  if (!cmd->has_redirections || scope == FACT_NO)
    return FACT_NO;
  if (clause->kind == SG_EFFECT_PIPE_REDIRECT_STAGE) {
    if (cmd->kind != SHELL_COMMAND_SIMPLE || cmd->token_count)
      return FACT_NO;
    return cmd->status_redirect_only ? scope : FACT_UNKNOWN;
  }
  if (!clause->owner_policy)
    return scope;
  if (cmd->kind != SHELL_COMMAND_SIMPLE || !cmd->token_count)
    return FACT_NO;
  fact_truth_t subject =
      memoized_command_test(subjects, node, clause->owner_policy, error);
  return subject < scope ? subject : scope;
}

static SHELL_NONNULL(1, 2, 3, 4) fact_truth_t
    pipeline_member_subject(const shell_dep_node_t *node,
                            const sg_effect_clause_t *clause,
                            command_subject_index_t *subjects,
                            sg_error_t *error, fact_truth_t redirect_scope) {
  if (clause->kind == SG_EFFECT_PIPE_CONDITIONAL_BODY)
    return node->cmd.kind == SHELL_COMMAND_CONDITIONAL ? FACT_YES : FACT_NO;
  if (clause->kind == SG_EFFECT_PIPE_ARITHMETIC_BODY)
    return node->cmd.kind == SHELL_COMMAND_ARITHMETIC ? FACT_YES : FACT_NO;
  if (pipeline_open_stage_kind(clause->kind))
    return pipeline_open_subject(node, clause, redirect_scope, subjects, error);
  if (node->cmd.kind != SHELL_COMMAND_SIMPLE || !node->cmd.token_count ||
      node->cmd.status_redirect_only)
    return FACT_NO;
  operand_storage_t storage;
  return selected_wrapper_subject(node, clause, &storage, subjects, error);
}

/* Observe aggregate normal completion of the selected stage's pipeline.
 * Neither the stage's own status nor subsequent list recovery decides this.
 * A missing status index or unrepresented pipeline cannot prove failure. */
static SHELL_NONNULL(1, 2, 5, 6, 7, 8, 10, 11) sg_error_t
    eval_pipeline_normal(const sg_effect_step_t *step,
                         const shell_dep_graph_t *graph,
                         const shell_flow_pipeline_status_index_t *status,
                         const shell_flow_pipeline_phase_status_t *phase_status,
                         command_subject_index_t *subjects, uint32_t *visits,
                         sg_effect_result_t *best, int *rank,
                         const shell_flow_command_index_t *commands,
                         setup_open_index_t *opens,
                         pipeline_open_scope_memo_t *scope_memo) {
  bool open_stage = pipeline_open_stage_kind(step->rule.first.kind);
  bool scoped = open_stage && open_budget_captures(&step->rule.first);
  const uint8_t *scope = NULL;
  if (scoped) {
    sg_error_t error = pipeline_redirect_scope(
        graph, &step->rule.first, commands, opens, visits, scope_memo, &scope);
    if (error != SG_OK)
      return error;
  }
  bool proof_only = step->pipeline_query & SG_PIPE_PROVED;
  bool passive = passive_pipeline_body_kind(step->rule.first.kind);
  shell_command_kind_t passive_kind =
      step->rule.first.kind == SG_EFFECT_PIPE_ARITHMETIC_BODY
          ? SHELL_COMMAND_ARITHMETIC
          : SHELL_COMMAND_CONDITIONAL;
  uint8_t forbidden = step->pipeline_query & SG_PIPE_FORBID_SUCCESS
                          ? SHELL_STATUS_SUCCESS
                          : SHELL_STATUS_FAILURE;
  for (uint32_t i = 0; i < graph->node_count; ++i) {
    if (++*visits > SG_EFFECT_MAX_VISITS)
      return SG_ERR_TRUNC;
    const shell_dep_node_t *node = &graph->nodes[i];
    if (node->type != SHELL_NODE_CMD ||
        node->cmd.status_pipeline == SHELL_DEP_PIPE_STATUS_NONE)
      continue;
    if (!open_stage && (node->cmd.status_redirect_only ||
                        (passive ? node->cmd.kind != passive_kind
                                 : node->cmd.kind != SHELL_COMMAND_SIMPLE ||
                                       !node->cmd.token_count)))
      continue;
    uint8_t head = status ? status->head[i] : SHELL_FLOW_NO_OWNER;
    uint8_t outcome = head == SHELL_FLOW_NO_OWNER ? SHELL_STATUS_EITHER
                      : phase_status ? phase_status->normal_return[i]
                                     : status->normal_return[head];
    if (proof_only ? outcome != forbidden : !(outcome & forbidden))
      continue;
    sg_error_t error = SG_OK;
    fact_truth_t subject =
        pipeline_member_subject(node, &step->rule.first, subjects, &error,
                                scoped ? scope[i] : FACT_YES);
    if (error != SG_OK)
      return error;
    if (subject == FACT_NO || (proof_only && subject != FACT_YES))
      continue;
    fact_truth_t violation =
        subject == FACT_YES && outcome == forbidden ? FACT_YES : FACT_UNKNOWN;
    consider(best, rank, step, violation, UINT32_MAX, UINT32_MAX, i,
             head == SHELL_FLOW_NO_OWNER ? UINT32_MAX : head);
    /* Keep a possible violation, but prefer a proved one for this rule. */
    if (violation == FACT_YES)
      break;
  }
  return SG_OK;
}

typedef struct {
  uint8_t possible[SHELL_STATUS_EITHER + 1u];
  uint8_t proved[SHELL_STATUS_EITHER + 1u];
} pipeline_member_witness_t;

static SHELL_NONNULL(1) uint8_t
    pipeline_member_selected(const shell_flow_pipeline_member_status_t *member,
                             uint8_t phases) {
  return ((phases & SG_EFFECT_PIPE_PEER_RAW_SUCCESS) ? member->raw_success
                                                     : 0) |
         ((phases & SG_EFFECT_PIPE_PEER_RAW_FAILURE) ? member->raw_failure
                                                     : 0) |
         ((phases & SG_EFFECT_PIPE_PEER_SETUP_FAILURE) ? member->setup_failure
                                                       : 0) |
         ((phases & SG_EFFECT_PIPE_PEER_REDIRECT_SUCCESS)
              ? member->redirect_success
              : 0);
}

/* Walk each certified source run from the peer's side. For each of the
 * three completion masks, retain a selected witness and, separately, a
 * member with no competing terminal result. This linear source census
 * imposes no causal order on concurrent pipeline members. */
static SHELL_NONNULL(1, 2, 3, 5, 6, 7, 8, 10, 11) sg_error_t
    eval_pipeline_member_pair(const sg_effect_step_t *step,
                              const shell_dep_graph_t *graph,
                              const uint8_t *head_by_owner,
                              const shell_flow_pipeline_member_index_t *members,
                              command_subject_index_t *subjects,
                              uint32_t *visits, sg_effect_result_t *best,
                              int *rank,
                              const shell_flow_command_index_t *command_phases,
                              setup_open_index_t *opens,
                              pipeline_open_scope_memo_t *scope_memo) {
  const uint8_t *redirect_scope[2] = {NULL, NULL};
  const sg_effect_clause_t *roles[2] = {&step->rule.first, &step->rule.second};
  bool scoped[2];
  for (unsigned role = 0; role < 2; ++role) {
    scoped[role] = pipeline_open_stage_kind(roles[role]->kind) &&
                   open_budget_captures(roles[role]);
    if (scoped[role]) {
      sg_error_t scope_error =
          pipeline_redirect_scope(graph, roles[role], command_phases, opens,
                                  visits, scope_memo, &redirect_scope[role]);
      if (scope_error != SG_OK)
        return scope_error;
    }
  }
  bool proof_only = step->pipeline_query & SG_PIPE_PROVED;
  bool require_peer = step->pipeline_query & SG_PIPE_REQUIRE_PEER;
  uint8_t phases = pipeline_peer_phases(&step->rule);
  uint8_t outcomes = pipeline_pair_outcomes(&step->rule);
  uint8_t trigger = pipeline_trigger_phases(&step->rule);
  unsigned order = step->rule.pipeline_peer_order;
  bool earlier = order == SG_EFFECT_PIPE_PEER_EARLIER ||
                 order == SG_EFFECT_PIPE_PEER_PREVIOUS;
  bool adjacent = order == SG_EFFECT_PIPE_PEER_NEXT ||
                  order == SG_EFFECT_PIPE_PEER_PREVIOUS;
  pipeline_member_witness_t run, unresolved;
  memset(&run, SHELL_FLOW_NO_OWNER, sizeof run);
  memset(&unresolved, SHELL_FLOW_NO_OWNER, sizeof unresolved);
  uint8_t current_head = SHELL_FLOW_NO_OWNER;
  sg_error_t error = SG_OK;
  for (uint32_t position = 0; position < graph->node_count; ++position) {
    uint32_t i = earlier ? position : graph->node_count - 1u - position;
    if (++*visits > SG_EFFECT_MAX_VISITS)
      return SG_ERR_TRUNC;
    const shell_dep_node_t *node = &graph->nodes[i];
    if (node->type != SHELL_NODE_CMD ||
        node->cmd.status_pipeline == SHELL_DEP_PIPE_STATUS_NONE)
      continue;
    uint8_t head = head_by_owner[i];
    pipeline_member_witness_t *suffix = &run;
    if (head == SHELL_FLOW_NO_OWNER) {
      if (members)
        continue;
      /* An incomplete source run cannot be paired with a member of a
       * different, fully represented run. Its own peers remain unknown. */
      suffix = &unresolved;
    } else if (head != current_head) {
      memset(&run, SHELL_FLOW_NO_OWNER, sizeof run);
      current_head = head;
    }
    bool commandless = node->cmd.kind == SHELL_COMMAND_SIMPLE &&
                       !node->cmd.token_count && node->cmd.has_redirections;
    uint8_t possible_phases =
        (commandless ? SG_EFFECT_PIPE_PEER_REDIRECT_SUCCESS
                     : SG_EFFECT_PIPE_PEER_RAW_SUCCESS |
                           SG_EFFECT_PIPE_PEER_RAW_FAILURE) |
        (node->cmd.has_redirections ? SG_EFFECT_PIPE_PEER_SETUP_FAILURE : 0);
    uint8_t triggered =
        members ? pipeline_member_selected(&members->member[i], trigger)
        : trigger & possible_phases ? SHELL_STATUS_EITHER
                                    : 0;
    triggered &= outcomes;
    if (triggered &&
        (require_peer || suffix->possible[triggered] != SHELL_FLOW_NO_OWNER)) {
      fact_truth_t first =
          pipeline_member_subject(node, &step->rule.first, subjects, &error,
                                  scoped[0] ? redirect_scope[0][i] : FACT_YES);
      if (error != SG_OK)
        return error;
      uint8_t possible = suffix->possible[triggered];
      uint8_t proved = suffix->proved[triggered];
      if (first != FACT_NO) {
        if (require_peer && proved == SHELL_FLOW_NO_OWNER) {
          bool missing =
              first == FACT_YES && members && possible == SHELL_FLOW_NO_OWNER;
          consider(best, rank, step, missing ? FACT_YES : FACT_UNKNOWN,
                   UINT32_MAX, UINT32_MAX, i,
                   possible == SHELL_FLOW_NO_OWNER ? UINT32_MAX : possible);
          if (missing)
            return SG_OK;
        }
        if (!require_peer) {
          bool certain = first == FACT_YES && proved != SHELL_FLOW_NO_OWNER;
          if (!proof_only || certain) {
            consider(best, rank, step, certain ? FACT_YES : FACT_UNKNOWN,
                     UINT32_MAX, UINT32_MAX, i, certain ? proved : possible);
            if (certain)
              return SG_OK;
          }
        }
      }
    }
    /* Once inspected as a trigger, even a nonmatching stage displaces an
     * adjacent peer. Avoid pruning conservative witnesses in unknown runs. */
    if (adjacent && head != SHELL_FLOW_NO_OWNER)
      memset(suffix, SHELL_FLOW_NO_OWNER, sizeof *suffix);
    uint8_t selected =
        members ? pipeline_member_selected(&members->member[i], phases)
        : phases & possible_phases ? SHELL_STATUS_EITHER
                                   : 0;
    if (!selected)
      continue;
    uint8_t competing =
        members ? pipeline_member_selected(&members->member[i], ~phases) : 0;
    fact_truth_t second =
        pipeline_member_subject(node, &step->rule.second, subjects, &error,
                                scoped[1] ? redirect_scope[1][i] : FACT_YES);
    if (error != SG_OK)
      return error;
    if (second == FACT_NO)
      continue;
    for (uint8_t mask = SHELL_STATUS_SUCCESS; mask <= SHELL_STATUS_EITHER;
         ++mask) {
      if (!(selected & mask))
        continue;
      suffix->possible[mask] = (uint8_t)i;
      if (members && second == FACT_YES && !(mask & ~selected) &&
          !(mask & competing))
        suffix->proved[mask] = (uint8_t)i;
    }
  }
  return SG_OK;
}

/* Without a successful CFG, do not treat a missing raw failure as a
 * proof. Membership is retained by dependency lowering even for a run
 * whose status is not certified. A null command has no policy subject. */
static SHELL_NONNULL(1, 2) void pipeline_unproved_owners(
    const shell_dep_graph_t *graph,
    shell_flow_pipeline_masking_t
        out[static SHELL_FLOW_PIPELINE_FAILURE_PHASE_COUNT]) {
  memset(out, 0, SHELL_FLOW_PIPELINE_FAILURE_PHASE_COUNT * sizeof *out);
  for (uint32_t i = 0; i < graph->node_count; ++i) {
    const shell_dep_node_t *node = &graph->nodes[i];
    if (node->type != SHELL_NODE_CMD ||
        node->cmd.kind != SHELL_COMMAND_SIMPLE || !node->cmd.token_count ||
        node->cmd.status_redirect_only ||
        node->cmd.status_pipeline == SHELL_DEP_PIPE_STATUS_NONE)
      continue;
    shell_flow_owner_insert(&out[SHELL_FLOW_PIPELINE_RAW_FAILURE].possible,
                            (uint8_t)i);
    if (node->cmd.has_redirections)
      shell_flow_owner_insert(&out[SHELL_FLOW_PIPELINE_SETUP_FAILURE].possible,
                              (uint8_t)i);
  }
}

typedef struct {
  const sg_effect_clause_t *selector;
  uint16_t spent;
  uint8_t owner;
} pipeline_failure_memo_t;

typedef struct {
  pipeline_failure_memo_t entry[2];
  uint8_t replace;
} pipeline_failure_cache_t;

/* Each represented rule touches at most the dependency owner bound.
 * Charging its compiled run multiplies bounded counts, not untrusted
 * lengths or a counter that has already accumulated earlier work. */
_Static_assert((uint64_t)SG_EFFECT_MAX_RULES *SHELL_DEP_MAX_NODES <= UINT32_MAX,
               "pipeline run work accounting");

/* Filter each grade at its own confidence. A proved mask cannot make an
 * unresolved argv selector known. Memoized work and the first witness
 * are independent of the current rule’s outcome and identity. */
static SHELL_NONNULL(1, 2, 3, 4, 5, 6, 7, 8) sg_error_t eval_pipe_failures(
    const sg_effect_step_t *step, const shell_dep_graph_t *graph,
    const shell_flow_owner_set_t *owners, command_subject_index_t *subjects,
    uint32_t *visits, sg_effect_result_t *best, int *rank,
    pipeline_failure_cache_t *cache, bool proved, uint8_t first) {
  const sg_effect_clause_t *selector = &step->rule.first;
  pipeline_failure_memo_t *memo = NULL;
  for (unsigned i = 0; i < 2; ++i)
    if (cache->entry[i].selector &&
        same_pipeline_selector(cache->entry[i].selector, selector)) {
      memo = &cache->entry[i];
      break;
    }
  uint8_t witness = SHELL_FLOW_NO_OWNER;
  if (memo) {
    if (memo->spent > SG_EFFECT_MAX_VISITS - *visits)
      return SG_ERR_TRUNC;
    *visits += memo->spent;
    witness = memo->owner;
  } else {
    uint32_t before = *visits;
    for (uint8_t owner = first; owner != SHELL_FLOW_NO_OWNER;
         owner = shell_flow_owner_next(owners, (uint8_t)(owner + 1u))) {
      if (++*visits > SG_EFFECT_MAX_VISITS)
        return SG_ERR_TRUNC;
      sg_error_t error = SG_OK;
      fact_truth_t subject = pipeline_member_subject(
          &graph->nodes[owner], selector, subjects, &error, FACT_YES);
      if (error != SG_OK)
        return error;
      if (subject == FACT_YES || (!proved && subject == FACT_UNKNOWN)) {
        witness = owner;
        break;
      }
    }
    memo = &cache->entry[cache->replace];
    cache->replace ^= 1u;
    *memo = (pipeline_failure_memo_t){selector, (uint16_t)(*visits - before),
                                      witness};
  }
  if (step->pipeline_repeat && (!proved || witness == SHELL_FLOW_NO_OWNER)) {
    uint32_t extra = (uint32_t)step->pipeline_repeat * memo->spent;
    if (extra > SG_EFFECT_MAX_VISITS - *visits)
      return SG_ERR_TRUNC;
    *visits += extra;
  }
  if (witness != SHELL_FLOW_NO_OWNER)
    consider(best, rank, step, proved ? FACT_YES : FACT_UNKNOWN, UINT32_MAX,
             UINT32_MAX, witness, UINT32_MAX);
  return SG_OK;
}
/* Single-resource evaluation needs no heap. If a second seeded rule
 * reaches evaluation, reserve only rows the plan and shared flow can use,
 * not one full row for every resource supported by the library. */
typedef struct {
  shell_flow_soft_limit_index_t first, *extra;
  uint8_t slot[2u * SHELL_FLOW_SOFT_LIMIT_COUNT], used;
} limit_rows_t;

_Static_assert(2u * SHELL_FLOW_SOFT_LIMIT_COUNT <= 32,
               "resource launch row mask");

static SHELL_NONNULL(1, 4) shell_flow_soft_limit_index_t *limit_row(
    limit_rows_t *rows, unsigned role, uint32_t eligible, sg_error_t *error) {
  uint8_t slot = rows->slot[role];
  if (!slot) {
    if (rows->used == 1u) {
      size_t count = 0;
      for (; eligible; eligible &= eligible - 1u)
        ++count;
      rows->extra = malloc((count - 1u) * sizeof(*rows->extra));
      if (!rows->extra) {
        *error = SG_ERR_MEMORY;
        return NULL;
      }
    }
    slot = rows->slot[role] = ++rows->used;
  }
  return slot == 1u ? &rows->first : &rows->extra[slot - 2u];
}

static SHELL_NONNULL(1, 2, 3, 4, 5, 6, 7, 8) sg_error_t
    eval_editor_option_write(const sg_effect_step_t *step,
                             const shell_dep_graph_t *graph,
                             const shell_flow_editor_write_index_t *writes,
                             const shell_flow_editor_state_index_t *state,
                             command_subject_index_t *subjects,
                             uint32_t *visits, sg_effect_result_t *best,
                             int *rank) {
  const sg_effect_clause_t *clause = &step->rule.first;
  uint8_t returns = clause->editor_option_return_mask
                        ? clause->editor_option_return_mask
                        : SHELL_STATUS_EITHER;
  sg_error_t error = SG_OK;
  for (uint32_t i = 0; i < graph->node_count; ++i) {
    if (++*visits > SG_EFFECT_MAX_VISITS)
      return SG_ERR_TRUNC;
    if (!((returns & SHELL_STATUS_SUCCESS) &&
          shell_flow_owner_contains(&writes->success, (uint8_t)i)) &&
        !((returns & SHELL_STATUS_FAILURE) &&
          shell_flow_owner_contains(&writes->failure, (uint8_t)i)))
      continue;
    unsigned entry = state->launch[i];
    if (!entry)
      continue;
    const shell_dep_node_t *node = &graph->nodes[i];
    unsigned selected =
        node->cmd.status_editor_options & clause->editor_option_writes;
    bool child = node->cmd.status_pipeline ||
                 (node->cmd.group_kinds & SHELL_GROUP_SUBSHELL);
    if (!selected ||
        (clause->editor_option_scope != SG_EFFECT_EDITOR_SCOPE_ALL &&
         child !=
             (clause->editor_option_scope == SG_EFFECT_EDITOR_SCOPE_CHILD)))
      continue;
    /* If any entry already agrees with every selected written value, the
     * assignment is not a proved change. An unselected write cannot count. */
    if (clause->editor_option_requires_change &&
        (entry & shell_editor_matching_configurations(selected)))
      continue;
    fact_truth_t subject =
        clause->owner_policy ? memoized_command_test(
                                   subjects, node, clause->owner_policy, &error)
                             : FACT_YES;
    if (error != SG_OK)
      return error;
    if (subject == FACT_YES) {
      consider(best, rank, step, FACT_YES, UINT32_MAX, UINT32_MAX, i,
               UINT32_MAX);
      break;
    }
  }
  return SG_OK;
}

static SHELL_NONNULL(1, 2, 5, 6, 7, 8) sg_error_t
    eval_editor_option_state(const sg_effect_step_t *step,
                             const shell_dep_graph_t *graph,
                             const shell_flow_command_index_t *commands,
                             const shell_flow_editor_state_index_t *state,
                             command_subject_index_t *subjects,
                             uint32_t *visits, sg_effect_result_t *best,
                             int *rank) {
  const sg_effect_clause_t *clause = &step->rule.first;
  unsigned passing =
      shell_editor_matching_configurations(clause->editor_option_required);
  bool proof_only = step->rule.action == SG_EFFECT_DENY_IF;
  uint32_t next = 0;
  for (;;) {
    uint32_t owner =
        next_effect_owner(commands, graph->node_count, &next, visits);
    if (owner == EFFECT_OWNER_LIMIT)
      return SG_ERR_TRUNC;
    if (owner == EFFECT_OWNER_END)
      return SG_OK;
    const shell_dep_node_t *node = &graph->nodes[owner];
    if (node->type != SHELL_NODE_CMD ||
        node->cmd.kind != SHELL_COMMAND_SIMPLE || !node->cmd.token_count)
      continue;
    unsigned cover = state ? state->launch[owner] : 0;
    /* The structural index includes both raw query edges. A computed
     * empty cover excludes this launch; an unavailable CFG does not. */
    if (state && !cover)
      continue;
    fact_truth_t met = !state               ? FACT_UNKNOWN
                       : !(cover & passing) ? FACT_NO
                       : cover & ~passing   ? FACT_UNKNOWN
                                            : FACT_YES;
    if (met == FACT_YES || (proof_only && met != FACT_NO))
      continue;
    sg_error_t error = SG_OK;
    fact_truth_t subject =
        memoized_command_test(subjects, node, clause->owner_policy, &error);
    if (error != SG_OK)
      return error;
    fact_truth_t truth = requirement_violation(subject, met);
    consider(best, rank, step, truth, UINT32_MAX, UINT32_MAX, owner,
             UINT32_MAX);
    if (truth == FACT_YES)
      return SG_OK;
  }
}

static SHELL_NONNULL(1, 2, 3, 6, 7, 8) sg_error_t
    effect_eval(const sg_effect_plan_t *plan, const shell_dep_graph_t *graph,
                sg_effect_result_t *out,
                const shell_command_arguments_t *arguments,
                scalar_origin_context_t *scalar_origins,
                document_key_context_t *document_keys, void **environment_rows,
                limit_rows_t *limit_rows,
                shell_flow_umask_cover_index_t *covers) {
  sg_effect_result_t best = {.status = SG_EFFECT_NO_MATCH};
  int rank = -1;
  uint32_t visits = 0;
  sg_error_t error = SG_OK;
  shell_flow_graph_t flow;
  prior_success_traces_t traces;
  traces.entry[0].verifier = traces.entry[1].verifier = NULL;
  traces.replace = 0;
  prior_success_results_t results = {0};
  prior_file_test_memo_t prior_file_test = {0};
  bool model_checked = false, modeled = false;
  bool commands_indexed = false, editor_writes_ready = false;
  shell_flow_editor_write_index_t editor_writes;
  bool editor_state_ready = false;
  shell_flow_editor_state_index_t editor_state;
  uint8_t cpu_limit_relation[SHELL_DEP_MAX_NODES];
  uint8_t pipe_failures_indexed = 0;
  uint8_t first_pipe_failure[SG_PIPE_QUERY_COUNT];
  shell_flow_pipeline_masking_t
      pipe_failures[SHELL_FLOW_PIPELINE_FAILURE_PHASE_COUNT];
  pipeline_failure_cache_t pipeline_failure_cache[SG_PIPE_QUERY_COUNT] = {0};
  prior_pipeline_memo_t prior_pipeline_memo = {0};
  shell_flow_pipeline_status_index_t pipeline_status;
  bool pipeline_status_ready = false, pipeline_members_ready = false;
  shell_flow_pipeline_member_index_t pipeline_members;
  enum { PASSIVE_RAW_PHASE_BASE = 5, PIPE_PHASE_CACHE_SLOTS = 7 };
  shell_flow_pipeline_phase_status_t
      pipeline_phase_status[PIPE_PHASE_CACHE_SLOTS];
  uint8_t pipeline_phases_ready = 0;
  passive_body_witness_t passive_pipe_body;
  bool passive_pipe_body_ready = false;
  shell_flow_pipeline_masking_t passive_pipe_open;
  bool passive_pipe_open_ready = false;
  bool umask_indexed = false;
  uint8_t umask_union_indexed = 0;
  shell_flow_umask_bits_t any_umask[2];
  shell_flow_umask_index_t umask;
  shell_flow_soft_limit_setup_index_t setup_limits[2];
  uint32_t limit_indexed = 0, limit_seeds = 0;
  bool limit_seeds_checked = false;
  shell_flow_umask_setup_index_t setup_umask;
  bool launch_cover_checked = false, launch_has_cover = false;
  setup_open_index_t setup_opens;
  pipeline_open_scope_memo_t pipeline_open_scopes = {0};
  setup_opens.ready = setup_opens.input_ready = false;
  setup_opens.scope = NULL;
  memset(setup_opens.original_owner, 0,
         graph->node_count * sizeof(setup_opens.original_owner[0]));
  setup_opens.keys = document_keys;
  shell_flow_point_set_t reached;
  shell_flow_command_index_t commands;
  env_prefix_index_t env_prefix;
  env_prefix.exact_environment = plan->exact_environment;
  env_prefix.count = 0;
  env_prefix.cache_width = plan->env_cache_width;
  env_prefix.inherited_storage = environment_rows;
  env_prefix.cold_profile_names = 0;
  for (unsigned j = 0; j < env_prefix.cache_width; ++j) {
    env_prefix.inherited[j].name = (sg_effect_operand_bytes_t){0};
    env_prefix.inherited_lru[j] = (uint8_t)j;
  }
  source_reference_memo_t origin_references;
  origin_references.model = NULL;
  if (plan->source_origins) {
    memset(origin_references.contributing_words, 0,
           graph->node_count * sizeof(*origin_references.contributing_words));
    for (size_t i = 0; i < ORIGIN_WORD_SLOTS; ++i)
      origin_references.words[i].token = 0;
  }
  command_subject_index_t subjects = {.graph = graph,
                                      .arguments = arguments,
                                      .source_references = &origin_references,
                                      .scalar_origins = scalar_origins,
                                      .document_keys = document_keys};
  background_output_memo_t background_outputs = {0};
  argv_property_memo_t data_form = {0};
  setting_projection_memo_t declared_setting;
  declared_setting.clause = NULL;
  file_projection_cache_t file_cache;
  file_cache.model = NULL;
  pipe_endpoint_index_t pipes;
  pipes.ready = false;
  pipes.environment_ready = false;
  pipes.mates_ready = false;
  pipes.direct_stdin_source_fd = 0;
  pipes.nonpipe_outputs_ready = false;
  pipes.auxiliary_ready = false;
  route_label_index_t route_labels;
  route_labels.memo.known = 0;
  open_route_index_t open_attempts;
  open_attempts.selector = NULL;
  flow_schedule_cache_t schedule;
  schedule.ready = false;
  schedule.cold_route_misses = 0;
  schedule.singleton_count = schedule.singleton_cyclic = 0;
  route_labels.selector = NULL;
  freshness_index_t freshness;
  freshness.path = NULL;
  freshness.outputs = &setup_opens;
  freshness.forward.ready = false;
  keyed_route_memo_t keyed_memo = {0};
  keyed_cleanup_memo_t cleanup_memo = {0};
  cleanup_flow_index_t cleanup_index;
  cleanup_index.root_count = 0;
  cleanup_index.exit_mask = SG_EFFECT_CLEANUP_EXIT_ALL;
  cleanup_index.exits_ready = false;
  cleanup_index.singleton_misses = 0;
  cleanup_index.uncut_ready = false;
  cleanup_index.reverse_ready = false;
  cleanup_index.last_cut_ready = false;
  cleanup_index.completion_ready = false;
  for (size_t p = 0; p < plan->count; ++p) {
    const sg_effect_step_t *step = &plan->steps[p];
    if (step->rank < rank ||
        (step->rank == rank && best.status == SG_EFFECT_MATCH))
      break;
    uint16_t queries = step->flow_queries;
    if (queries & SG_FLOW_SCOPED_ORIGIN) {
      bool has_route;
      if (nonpipe_output_kind(step->rule.second.kind)) {
        has_route = diagnostic_output_prepare(
            graph, &pipes, nonpipe_output_lane(step->rule.second.kind));
      } else if (auxiliary_pipe_scope_kind(step->rule.second.kind)) {
        const sg_effect_clause_t *sink = &step->rule.second;
        uint16_t cursor = origin_auxiliary_begin(graph, &pipes, sink);
        has_route = shell_dep_pipe_receivers_next(
                        graph, &pipes.auxiliary, sink->pipe_receiver_descriptor,
                        sink->pipe_producer_descriptor == 2u ? 2u : 1u,
                        &cursor) < graph->edge_count;
      } else {
        pipe_endpoint_prepare(graph, &pipes);
        unsigned lane = policy_pipe_output_lane(&step->rule.second);
        has_route = pipes.streams.count[lane] != 0;
      }
      if (!has_route)
        queries &= ~SG_FLOW_SCOPED_ORIGIN;
    }
    if (queries && !model_checked) {
      modeled = shell_flow_graph_build(graph, &flow);
      model_checked = true;
    }
    /* Raw invocation prior-success needs only its cut trace. Setup
     * targets additionally bind to the shared reached-setup census. */
    bool predicate_guard = file_observation_kind(step->rule.second.kind);
    bool pipeline_guard = !pipeline_member_pair_action(step->rule.action) &&
                          prior_pipeline_role_kind(step->rule.second.kind);
    if (((queries && queries != SG_FLOW_PRIOR) || predicate_guard ||
         pipeline_guard) &&
        modeled && !commands_indexed) {
      shell_flow_forward_index(&flow, SHELL_FLOW_ENTRY_ID, &reached);
      shell_flow_command_index_build(&flow, &reached, &commands);
      commands_indexed = true;
    }
    if (modeled && !pipeline_status_ready &&
        (predicate_guard || pipeline_guard ||
         ((queries & SG_FLOW_PIPE_FAILURE) &&
          (step->pipeline_query &
           (SG_PIPE_COMPLETION | SG_PIPE_MEMBER_PAIR))))) {
      unsigned charge = graph->node_count + flow.point_count;
      if (charge > SG_EFFECT_MAX_VISITS - visits)
        return SG_ERR_TRUNC;
      visits += charge;
      shell_flow_pipeline_status_index_build(graph, &flow, &reached,
                                             &pipeline_status);
      pipeline_status_ready = true;
    }
    if (modeled && !editor_state_ready &&
        (step->rule.first.kind == SG_EFFECT_COMMAND_EDITOR_OPTION_STATE ||
         step->rule.first.kind == SG_EFFECT_EDITOR_OPTION_WRITE)) {
      if (flow.point_count > SG_EFFECT_MAX_VISITS - visits)
        return SG_ERR_TRUNC;
      visits += flow.point_count;
      ensure_flow_schedule(&flow, &reached, &schedule);
      shell_flow_editor_state_index_build(graph, &flow, &commands,
                                          &schedule.value, &editor_state);
      editor_state_ready = true;
    }
    if (step->rule.first.kind == SG_EFFECT_COMMAND_EDITOR_OPTION_STATE) {
      error = eval_editor_option_state(step, graph, modeled ? &commands : NULL,
                                       modeled ? &editor_state : NULL,
                                       &subjects, &visits, &best, &rank);
      if (error != SG_OK)
        return error;
      continue;
    }
    if (step->rule.first.kind == SG_EFFECT_EDITOR_OPTION_WRITE) {
      if (!modeled)
        continue;
      if (!editor_writes_ready) {
        unsigned charge = commands.success_count + commands.failure_count;
        if (charge > SG_EFFECT_MAX_VISITS - visits)
          return SG_ERR_TRUNC;
        visits += charge;
        shell_flow_editor_write_index_build(graph, &flow, &commands,
                                            &editor_writes);
        editor_writes_ready = true;
      }
      error =
          eval_editor_option_write(step, graph, &editor_writes, &editor_state,
                                   &subjects, &visits, &best, &rank);
      if (error != SG_OK)
        return error;
      continue;
    }
    if (predicate_guard) {
      error = eval_prior_file_test(
          step, graph, modeled ? &flow : NULL, modeled ? &reached : NULL,
          modeled ? &commands : NULL, &setup_opens, &subjects, &prior_file_test,
          &visits, &best, &rank, modeled ? &pipeline_status : NULL, &schedule);
      if (error != SG_OK)
        return error;
      continue;
    }
    if (queries & SG_FLOW_PRIOR) {
      const shell_flow_reverse_t *pipeline_reverse = NULL;
      if (pipeline_guard && modeled && step->rule.pipeline_completion_phase) {
        if (!cleanup_index.reverse_ready) {
          if (flow.point_count > SG_EFFECT_MAX_VISITS - visits)
            return SG_ERR_TRUNC;
          visits += flow.point_count;
          shell_flow_reverse_build(&flow, &cleanup_index.reverse);
          cleanup_index.reverse_ready = true;
        }
        pipeline_reverse = &cleanup_index.reverse;
      }
      error = eval_prior_success(
          step, graph, modeled ? &flow : NULL, &visits, &best, &rank, &traces,
          &results, &subjects, commands_indexed ? &commands : NULL,
          &setup_opens, modeled ? &reached : NULL,
          pipeline_guard && modeled ? &pipeline_status : NULL,
          &prior_pipeline_memo, pipeline_reverse);
      if (error != SG_OK)
        return error;
      continue;
    }
    if (queries & SG_FLOW_PASSIVE_PIPE_OPEN) {
      bool proof_only =
          step->rule.action == SG_EFFECT_DENY_IF_PIPE_SETUP_FAILURE_MASKED;
      if (!modeled && proof_only)
        continue;
      if (!passive_pipe_open_ready) {
        if (modeled)
          shell_flow_pipeline_passive_setup_masking_build(
              graph, &flow, &commands, &passive_pipe_open);
        else
          passive_pipe_open_candidates(graph, &passive_pipe_open);
        passive_pipe_open_ready = true;
      }
      error = eval_passive_pipe_open(step, graph, modeled ? &commands : NULL,
                                     proof_only ? &passive_pipe_open.proved
                                                : &passive_pipe_open.possible,
                                     &setup_opens, &visits, &best, &rank);
      if (error != SG_OK)
        return error;
      continue;
    }
    if (queries & SG_FLOW_PIPE_FAILURE) {
      uint8_t query = step->pipeline_query;
      bool proved = query & SG_PIPE_PROVED;
      if (!modeled && proved)
        continue;
      if (query & SG_PIPE_MEMBER_PAIR) {
        if (!pipeline_status_ready) {
          if (graph->node_count > SG_EFFECT_MAX_VISITS - visits)
            return SG_ERR_TRUNC;
          visits += graph->node_count;
          shell_flow_pipeline_source_heads(graph, pipeline_status.head);
          pipeline_status_ready = true;
        }
        if (modeled && !pipeline_members_ready) {
          unsigned charge = graph->node_count + commands.success_count +
                            commands.failure_count + commands.setup_count;
          if (charge > SG_EFFECT_MAX_VISITS - visits)
            return SG_ERR_TRUNC;
          visits += charge;
          shell_flow_pipeline_member_index_build(
              graph, &flow, &commands, &pipeline_status, &pipeline_members);
          pipeline_members_ready = true;
        }
        uint32_t before = visits;
        error = eval_pipeline_member_pair(step, graph, pipeline_status.head,
                                          modeled ? &pipeline_members : NULL,
                                          &subjects, &visits, &best, &rank,
                                          modeled ? &commands : NULL,
                                          &setup_opens, &pipeline_open_scopes);
        if (error != SG_OK)
          return error;
        /* A certain result would stop each original sorted run on its
         * first rule. Otherwise retain the budget of the equivalent
         * scans even though their witnesses cannot improve the verdict. */
        if (rank != step->rank || best.status != SG_EFFECT_MATCH) {
          uint32_t extra = step->pipeline_repeat * (visits - before);
          if (extra > SG_EFFECT_MAX_VISITS - visits)
            return SG_ERR_TRUNC;
          visits += extra;
        }
        continue;
      }
      if (query & SG_PIPE_COMPLETION) {
        const shell_flow_pipeline_phase_status_t *selected_phase = NULL;
        if (modeled && step->rule.pipeline_completion_phase) {
          unsigned raw = step->rule.pipeline_completion_phase - 1u;
          bool passive = passive_pipeline_body_kind(step->rule.first.kind);
          unsigned slot = raw + (passive ? PASSIVE_RAW_PHASE_BASE : 0u);
          shell_flow_pipeline_phase_t phase = pipeline_completion_phase[raw];
          if (!(pipeline_phases_ready & (1u << slot))) {
            unsigned charge =
                passive ? graph->node_count
                : phase == SHELL_FLOW_PIPELINE_PHASE_RAW_SUCCESS
                    ? commands.success_count
                : phase == SHELL_FLOW_PIPELINE_PHASE_RAW_FAILURE
                    ? commands.failure_count
                : phase == SHELL_FLOW_PIPELINE_PHASE_RAW_RETURN
                    ? (unsigned)commands.success_count + commands.failure_count
                    : commands.setup_count;
            if (charge > SG_EFFECT_MAX_VISITS - visits)
              return SG_ERR_TRUNC;
            visits += charge;
            if (passive)
              shell_flow_pipeline_passive_body_status_build(
                  graph, &pipeline_status,
                  raw ? SHELL_STATUS_FAILURE : SHELL_STATUS_SUCCESS,
                  &pipeline_phase_status[slot]);
            else
              shell_flow_pipeline_phase_status_build(
                  graph, &flow, &commands, phase, &pipeline_phase_status[slot]);
            pipeline_phases_ready |= (uint8_t)(1u << slot);
          }
          selected_phase = &pipeline_phase_status[slot];
        }
        error = eval_pipeline_normal(
            step, graph, modeled ? &pipeline_status : NULL, selected_phase,
            &subjects, &visits, &best, &rank, modeled ? &commands : NULL,
            &setup_opens, &pipeline_open_scopes);
        if (error != SG_OK)
          return error;
        continue;
      }
      if (passive_pipeline_body_kind(step->rule.first.kind)) {
        if (!passive_pipe_body_ready) {
          if (graph->node_count > SG_EFFECT_MAX_VISITS - visits)
            return SG_ERR_TRUNC;
          visits += graph->node_count;
          build_passive_body_witnesses(graph, modeled ? &flow : NULL,
                                       modeled ? &reached : NULL,
                                       &passive_pipe_body);
          passive_pipe_body_ready = true;
        }
        bool arithmetic =
            step->rule.first.kind == SG_EFFECT_PIPE_ARITHMETIC_BODY;
        uint8_t owner = passive_pipe_body.owner[arithmetic][proved];
        if (owner != SHELL_FLOW_NO_OWNER)
          consider(&best, &rank, step, proved ? FACT_YES : FACT_UNKNOWN,
                   UINT32_MAX, UINT32_MAX, owner, UINT32_MAX);
        continue;
      }
      shell_flow_pipeline_failure_phase_t phase = query & SG_PIPE_SETUP;
      uint8_t bit = (uint8_t)(1u << phase);
      if (!(pipe_failures_indexed & bit)) {
        if (modeled) {
          if (plan->pipeline_proof_phases & bit)
            shell_flow_pipeline_masking_build(graph, &flow, &commands, phase,
                                              &pipe_failures[phase]);
          else if (phase == SHELL_FLOW_PIPELINE_SETUP_FAILURE)
            shell_flow_pipeline_masked_setup_failures(
                graph, &flow, &commands, &pipe_failures[phase].possible);
          else
            shell_flow_pipeline_masked_failures(graph, &flow, &commands,
                                                &pipe_failures[phase].possible);
          first_pipe_failure[phase] =
              shell_flow_owner_next(&pipe_failures[phase].possible, 0);
          if (plan->pipeline_proof_phases & bit)
            first_pipe_failure[phase | SG_PIPE_PROVED] =
                shell_flow_owner_next(&pipe_failures[phase].proved, 0);
        } else {
          pipeline_unproved_owners(graph, pipe_failures);
          for (unsigned j = 0; j < SHELL_FLOW_PIPELINE_FAILURE_PHASE_COUNT; ++j)
            first_pipe_failure[j] =
                shell_flow_owner_next(&pipe_failures[j].possible, 0);
          pipe_failures_indexed =
              (1u << SHELL_FLOW_PIPELINE_FAILURE_PHASE_COUNT) - 1u;
        }
        pipe_failures_indexed |= bit;
      }
      /* An empty owner set has no selector work and no possible finding. */
      uint8_t first = first_pipe_failure[query];
      if (first == SHELL_FLOW_NO_OWNER)
        continue;

      const shell_flow_owner_set_t *owners =
          proved ? &pipe_failures[phase].proved
                 : &pipe_failures[phase].possible;
      error = eval_pipe_failures(step, graph, owners, &subjects, &visits, &best,
                                 &rank, &pipeline_failure_cache[query], proved,
                                 first);
      if (error != SG_OK)
        return error;
      continue;
    }

    if (queries & SG_FLOW_OPEN_KEY_PRIOR) {
      error = eval_scoped_open_verification(
          step, graph, modeled ? &flow : NULL, modeled ? &commands : NULL,
          &reached, &setup_opens, &open_attempts, &schedule, &visits, &best,
          &rank, &subjects);
      if (error != SG_OK)
        return error;
      continue;
    }
    const shell_flow_point_set_t *completion_live = NULL;
    if (((queries & (SG_FLOW_OPEN_BUDGET | SG_FLOW_ROUTE)) ||
         route_exclusion_action(step->rule.action)) &&
        modeled && step->rule.budget_exits) {
      if (select_cleanup_exits(&cleanup_index, step->rule.budget_exits)) {
        cleanup_memo.create = NULL;
        open_attempts.cleanup = NULL;
      }
      ensure_cleanup_exits(&flow, &cleanup_index);
      if (!cleanup_index.root_count)
        continue;
      completion_live = cleanup_uncut(&flow, &cleanup_index);
      if (!shell_flow_point_contains(completion_live, SHELL_FLOW_ENTRY_ID))
        continue;
    }
    if (queries & SG_FLOW_OPEN_BUDGET) {
      error = eval_open_budget(step, graph, modeled ? &flow : NULL,
                               modeled ? &commands : NULL, &reached,
                               &setup_opens, &open_attempts, &schedule, &visits,
                               &best, &rank, &subjects, completion_live);
      if (error != SG_OK)
        return error;
      continue;
    }
    if (queries & SG_FLOW_INPUT_OPEN) {
      bool decided = false;
      error =
          eval_input_open(step, graph, modeled ? &commands : NULL, &setup_opens,
                          &subjects, &visits, &best, &rank, &decided);
      if (error != SG_OK)
        return error;
      if (decided)
        break;
      continue;
    }
    if (queries & SG_FLOW_OUTPUT_OPEN) {
      bool decided = false;
      error = eval_output_open(step, graph, modeled ? &commands : NULL,
                               &setup_opens, &subjects, &visits, &best, &rank,
                               &decided);
      if (error != SG_OK)
        return error;
      if (decided)
        break;
      continue;
    }
    if (queries & SG_FLOW_UMASK) {
      if (modeled && !umask_indexed) {
        if (covers)
          shell_flow_umask_index_build_covered(
              graph, &flow, &commands, schedule.ready ? &schedule.value : NULL,
              &umask, plan->setup_umask ? &setup_umask : NULL, covers);
        else
          shell_flow_umask_index_build_scheduled(
              graph, &flow, &commands, schedule.ready ? &schedule.value : NULL,
              &umask, plan->setup_umask ? &setup_umask : NULL);
        umask_indexed = true;
      }
      bool setup = step->rule.first.kind == SG_EFFECT_FILE_SETUP_UMASK;
      const shell_flow_umask_cover_t *selected_covers =
          modeled && covers && step->rule.first.umask_cover_violations
              ? setup ? covers->setup : covers->launch
              : NULL;
      if (step->rule.action == SG_EFFECT_DENY_IF && !selected_covers) {
        unsigned bit = 1u << setup;
        if (!(umask_union_indexed & bit)) {
          any_umask[setup] =
              !modeled ? (shell_flow_umask_bits_t){0}
              : !setup ? umask_union(&flow, commands.invocation,
                                     commands.invocation_count, umask.launch)
              : graph->output_opens_captured
                  ? umask_union(&flow, commands.setup, commands.setup_count,
                                setup_umask.setup)
                  : (shell_flow_umask_bits_t){0};
          umask_union_indexed |= bit;
        }
        if (!umask_conflicts(any_umask[setup], &step->rule.first)) {
          uint32_t charge = setup ? graph->edge_count : graph->node_count;
          /* Retain the logical charge of an exhaustive miss, without a
           * repeated owner/edge walk or command policy lookup. */
          if (charge > SG_EFFECT_MAX_VISITS - visits)
            return SG_ERR_TRUNC;
          visits += charge;
          continue;
        }
      }
      bool decided = false;
      if (setup)
        error = eval_required_setup_umask(
            step, graph, modeled ? &commands : NULL,
            modeled ? &setup_umask : NULL, selected_covers, &setup_opens,
            &subjects, &visits, &best, &rank, &decided);
      else
        error = eval_required_umask(step, graph, modeled ? &commands : NULL,
                                    modeled ? &umask : NULL, selected_covers,
                                    &subjects, &visits, &best, &rank, &decided,
                                    &data_form);
      if (error != SG_OK)
        return error;
      if (decided)
        break;
      continue;
    }
    if (queries & SG_FLOW_CLEANUP) {
      if (modeled) {
        if (select_cleanup_exits(&cleanup_index, step->rule.cleanup_exits)) {
          cleanup_memo.create = NULL;
          open_attempts.cleanup = NULL;
        }
        if (step->rule.cleanup_exits) {
          ensure_cleanup_exits(&flow, &cleanup_index);
          if (!cleanup_index.root_count)
            continue;
        }
      }
      if (setup_path_selector_kind(step->rule.first.kind)) {
        error = eval_open_cleanup(step, graph, modeled ? &flow : NULL,
                                  modeled ? &commands : NULL, &reached,
                                  &setup_opens, &open_attempts, &cleanup_index,
                                  &schedule, &visits, &best, &rank, &subjects);
      } else if (command_byte_key_kind(step->rule.first.kind) ||
                 step->rule.first.kind == SG_EFFECT_COMMAND_FILE_TAIL ||
                 route_binding_kind(step->rule.first.kind) ||
                 (modeled && !step->rule.first.path))
        error =
            eval_keyed_cleanup(step, graph, modeled ? &flow : NULL, &commands,
                               &reached, &cleanup_index, &schedule,
                               &cleanup_memo, &visits, &best, &rank, &subjects);
      else
        error = eval_cleanup(step, graph, modeled ? &flow : NULL, &commands,
                             &cleanup_index, &visits, &best, &rank, &subjects);
      if (error != SG_OK)
        return error;
      continue;
    }
    if (queries & SG_FLOW_ROUTE) {
      error = eval_route_requirement(
          step, graph, modeled ? &flow : NULL, &commands, &reached,
          &route_labels, &schedule, &visits, &best, &rank, &subjects,
          completion_live, &setup_opens, &open_attempts);
      if (error != SG_OK)
        return error;
      continue;
    }
    if (queries & SG_FLOW_KEYED_PAIR) {
      error = eval_keyed_route(step, graph, modeled ? &flow : NULL, &commands,
                               &reached, &freshness, &schedule, &keyed_memo,
                               &visits, &best, &rank, &subjects, &setup_opens,
                               &open_attempts, completion_live);
      if (error != SG_OK)
        return error;
      continue;
    }
    if (pipe_env_literal_action(step->rule.action) ||
        pipe_env_equality_action(step->rule.action) ||
        pipe_env_precedence_rule(&step->rule)) {
      bool decided = false;
      error = eval_pipe_env(step, graph, &env_prefix, &pipes, &subjects,
                            &visits, &best, &rank, &decided);
      if (error != SG_OK)
        return error;
      if (decided)
        break;
      continue;
    }
    if (step->flow_queries & SG_FLOW_SCOPED_ORIGIN) {
      bool decided = false;
      error = eval_scoped_origin(step, graph, modeled ? &commands : NULL,
                                 &pipes, &subjects, &data_form, &visits, &best,
                                 &rank, &decided);
      if (error != SG_OK)
        return error;
      if (decided)
        break;
      continue;
    }
    if (step->rule.action == SG_EFFECT_REQUIRE_PIPE_STDOUT_ONLY) {
      bool decided = false;
      error = eval_pipe_stdout_only(step, graph, &pipes, &subjects, &visits,
                                    &best, &rank, &decided);
      if (error != SG_OK)
        return error;
      if (decided)
        break;
      continue;
    }
    uint8_t scope_opens = rule_launch_scope_open_captures(&step->rule);
    bool output =
        graph->output_opens_captured && (scope_opens & SG_CAPTURE_OUTPUT_OPENS);
    bool input =
        graph->input_opens_captured && (scope_opens & SG_CAPTURE_INPUT_OPENS);
    if (modeled && (input || output)) {
      if (!launch_cover_checked) {
        launch_cover_checked = true;
        if (commands.invocation_count > SG_EFFECT_MAX_VISITS - visits)
          return SG_ERR_TRUNC;
        visits += commands.invocation_count;
        for (uint16_t j = 0; j < commands.invocation_count; j++) {
          uint8_t owner = flow.points[commands.invocation[j]].owner;
          if (graph->nodes[owner].cmd.cwd_alternate) {
            launch_has_cover = true;
            break;
          }
        }
      }
      if (launch_has_cover) {
        unsigned scans = input ? (!setup_opens.ready + !setup_opens.input_ready)
                               : !setup_opens.ready;
        if (scans * graph->edge_count > SG_EFFECT_MAX_VISITS - visits)
          return SG_ERR_TRUNC;
        visits += scans * graph->edge_count;
        if (input)
          index_input_opens(graph, &commands, &setup_opens);
        else
          index_setup_opens(graph, &commands, &setup_opens);
        document_keys->setup_owners = setup_opens.original_owner;
      }
    }
    if ((step->rule.join & SG_EFFECT_JOIN_OPERANDS) ||
        step->rule.action ==
            SG_EFFECT_REQUIRE_MATCHING_RELATIVE_FILE_OPERANDS) {
      bool decided = false;
      error =
          eval_operand_pair(step, graph, queries && modeled ? &commands : NULL,
                            &visits, &best, &rank, &decided, &subjects);
      if (error != SG_OK)
        return error;
      if (decided)
        break;
      continue;
    }
    if (queries & (SG_FLOW_UNARY_COMMAND | SG_FLOW_SETUP_LIMIT)) {
      const shell_flow_soft_limit_index_t *limit_index = NULL;
      bool setup_limit = queries & SG_FLOW_SETUP_LIMIT;
      shell_flow_soft_limit_resource_t resource =
          setup_limit ? setup_limit_resource(step->rule.first.kind)
                      : soft_limit_resource(step->rule.first.kind);
      shell_flow_soft_limit_setup_index_t *setup_row = NULL;
      if (modeled && resource != SHELL_FLOW_SOFT_LIMIT_COUNT) {
        uint32_t bit = UINT32_C(1) << resource;
        if (!limit_seeds_checked) {
          if (commands.success_count > SG_EFFECT_MAX_VISITS - visits)
            return SG_ERR_TRUNC;
          visits += commands.success_count;
          limit_seeds =
              shell_flow_soft_limit_seed_mask(graph, &flow, &commands);
          limit_seeds_checked = true;
        }
        if (limit_seeds & bit) {
          if (plan->setup_limit_resources & bit)
            setup_row = &setup_limits[resource == SHELL_FLOW_SOFT_LIMIT_NOFILE];
          uint32_t eligible = (limit_seeds & plan->soft_launch_limits) |
                              ((limit_seeds & plan->hard_launch_limits)
                               << SHELL_FLOW_SOFT_LIMIT_COUNT);
          unsigned hard_role = resource + SHELL_FLOW_SOFT_LIMIT_COUNT;
          shell_flow_soft_limit_index_t *soft = NULL, *hard = NULL;
          if (plan->soft_launch_limits & bit) {
            soft = limit_row(limit_rows, resource, eligible, &error);
            if (error != SG_OK)
              return error;
          }
          if (plan->hard_launch_limits & bit) {
            hard = limit_row(limit_rows, hard_role, eligible, &error);
            if (error != SG_OK)
              return error;
          }
          if (!(limit_indexed & bit)) {
            if (flow.point_count > SG_EFFECT_MAX_VISITS - visits)
              return SG_ERR_TRUNC;
            visits += flow.point_count;
            ensure_flow_schedule(&flow, &reached, &schedule);
            if (resource == SHELL_FLOW_SOFT_LIMIT_CPU &&
                plan->cpu_limit_relation)
              shell_flow_resource_limit_index_build_relational(
                  graph, &flow, &commands, &schedule.value, limit_seeds,
                  resource, soft ? soft->launch : NULL,
                  hard ? hard->launch : NULL, NULL, cpu_limit_relation);
            else
              shell_flow_resource_limit_index_build(
                  graph, &flow, &commands, &schedule.value, limit_seeds,
                  resource, soft ? soft->launch : NULL,
                  hard ? hard->launch : NULL,
                  setup_row ? setup_row->setup : NULL);
            limit_indexed |= bit;
          }
          limit_index = step->rule.first.resource_hard_limit ? hard : soft;
        }
      }
      bool decided = false;
      if (setup_limit)
        error = eval_open_setup_limit(step, graph, modeled ? &commands : NULL,
                                      setup_row, &setup_opens, &subjects,
                                      &visits, &best, &rank, &decided);
      else
        error = eval_required_command(
            step, graph, modeled ? &commands : NULL, &visits, &best, &rank,
            &decided, &subjects, &data_form, &pipes,
            plan->file_projection_reuse ? &file_cache : NULL, limit_index,
            step->rule.first.cpu_soft_equals_hard ? cpu_limit_relation : NULL);
      if (error != SG_OK)
        return error;
      if (decided)
        break;
      continue;
    }
    if (queries & (SG_FLOW_UNARY_ENV | SG_FLOW_DECLARED_SETTING)) {
      bool decided = false;
      env_flow_context_t context = {graph, modeled ? &flow : NULL,
                                    modeled ? &commands : NULL, &reached,
                                    &schedule};
      if (queries & SG_FLOW_DECLARED_SETTING)
        error = eval_declared_setting(step, &context, &env_prefix, &subjects,
                                      &declared_setting, &visits, &best, &rank,
                                      &decided);
      else
        error = eval_required_env(
            step, &context, &env_prefix, &subjects, &visits, &best, &rank,
            &decided, plan->file_projection_reuse ? &file_cache : NULL, &pipes,
            &setup_opens, &data_form);
      if (error != SG_OK)
        return error;
      if (decided)
        break;
      continue;
    }
    if (background_output_action(step->rule.action)) {
      uint8_t captures = background_open_captures(step->rule.action);
      const sg_effect_clause_t *reader =
          step->rule.second.kind == SG_EFFECT_NONE ? NULL : &step->rule.second;
      error =
          background_output_conflict(graph, &step->rule.first, reader, captures,
                                     &subjects, &visits, &background_outputs);
      if (error != SG_OK)
        return error;
      if (step->rule.background_conflict_proof_only &&
          background_outputs.conflict != FACT_YES)
        continue;
      consider(&best, &rank, step, background_outputs.conflict, UINT32_MAX,
               UINT32_MAX, background_outputs.first, background_outputs.second);
      if (background_outputs.conflict == FACT_YES)
        break;
      continue;
    }
    if (step->rule.join == SG_EFFECT_JOIN_SCOPE) {
      bool decided = false;
      error =
          eval_scope(step, graph, &visits, &best, &rank, &decided, &subjects);
      if (error != SG_OK)
        return error;
      if (decided)
        break;
      continue;
    }
    bool first_node = node_kind(step->rule.first.kind);
    bool second_node = node_kind(step->rule.second.kind);
    uint32_t first_count = first_node ? graph->node_count : graph->edge_count;
    uint32_t second_count = second_node ? graph->node_count : graph->edge_count;
    operand_storage_t first_storage, second_storage;
    for (uint32_t i = 0; i < first_count; ++i) {
      if (++visits > SG_EFFECT_MAX_VISITS)
        return SG_ERR_TRUNC;
      effect_fact_t a;
      bool projected = project_clause(graph, i, &step->rule.first, &a,
                                      &first_storage, &error, &subjects);
      if (error != SG_OK)
        return error;
      if (!projected)
        continue;
      effect_file_key_t ka;
      ka.length = FILE_KEY_UNREAD;
      fact_truth_t first = step->rule.action == SG_EFFECT_REQUIRE
                               ? requirement_test(graph, &step->rule.first,
                                                  a.owner, &error, &subjects)
                               : clause_test(graph, &step->rule.first, &a, &ka,
                                             &error, &subjects);
      if (error != SG_OK)
        return error;
      if (first == FACT_NO ||
          (first == FACT_UNKNOWN && step->rule.action == SG_EFFECT_DENY_IF))
        continue;
      uint32_t first_edge = first_node ? UINT32_MAX : i;
      if (step->rule.second.kind == SG_EFFECT_NONE) {
        consider(&best, &rank, step, first, first_edge, UINT32_MAX, a.owner,
                 UINT32_MAX);
        if (first == FACT_YES)
          goto done; /* No later rule can contribute a stronger outcome. */
        continue;
      }
      for (uint32_t j = 0; j < second_count; ++j) {
        if (++visits > SG_EFFECT_MAX_VISITS)
          return SG_ERR_TRUNC;
        effect_fact_t b;
        if (j == i && first_node == second_node)
          continue;
        projected = project_clause(graph, j, &step->rule.second, &b,
                                   &second_storage, &error, &subjects);
        if (error != SG_OK)
          return error;
        if (!projected)
          continue;
        effect_file_key_t kb;
        kb.length = FILE_KEY_UNREAD;
        fact_truth_t joined =
            join_test(graph, step->rule.join, &a, &b, &ka, &kb);
        if (joined == FACT_NO)
          continue;
        fact_truth_t second =
            clause_test(graph, &step->rule.second, &b, &kb, &error, &subjects);
        if (error != SG_OK)
          return error;
        fact_truth_t truth = joined < second ? joined : second;
        if (first < truth)
          truth = first;
        consider(&best, &rank, step, truth, first_edge,
                 second_node ? UINT32_MAX : j, a.owner, b.owner);
        if (truth == FACT_YES)
          goto done;
      }
    }
  }
done:
  *out = best;
  return SG_OK;
}

sg_error_t sg_effect_eval(const sg_effect_plan_t *plan,
                          const shell_dep_graph_t *graph,
                          sg_effect_result_t *out,
                          const shell_command_arguments_t *arguments) {
  /* No argument expansion view means the effect evaluator cannot prove an
   * exact dynamic field, even when the retained graph owns a scalar journal. */
  /* CASE marks retained exact dispatch observations, not missing coverage. */
  document_key_context_t keys = {.attempted = plan->count < 2u};
  scalar_origin_context_t context;
  context.events = NULL;
  context.command_view.owner = SHELL_FLOW_NO_OWNER;
  bool can_trace = plan->scalar_origins && arguments && graph->sair_source &&
                   graph->scalar_assignment_count &&
                   !(graph->status & ~SHELL_DEP_STATUS_SAIR_CASE);
  void *environment_rows = NULL;
  limit_rows_t limit_rows;
  memset(limit_rows.slot, 0, sizeof limit_rows.slot);
  limit_rows.used = 0;
  limit_rows.extra = NULL;
  shell_flow_umask_cover_index_t *covers =
      plan->umask_cover_violations ? malloc(sizeof(*covers)) : NULL;
  if (plan->umask_cover_violations && !covers)
    return SG_ERR_MEMORY;
  sg_error_t error =
      effect_eval(plan, graph, out, arguments, can_trace ? &context : NULL,
                  &keys, &environment_rows, &limit_rows, covers);
  free(covers);
  free(limit_rows.extra);
  free(environment_rows);
  free(keys.arena);
  free(context.events);
  return error;
}
