# Curated, bounded inputs for the repository smoke fuzzers.  Keep these lists
# explicit: libFuzzer writes hash-named discoveries beside a supplied corpus,
# and those disposable files must never become implicit smoke-test inputs.

set(SHELLCLAVE_SHELLGATE_SMOKE_SEEDS
  arithmetic_command.txt
  basic_commands.txt
  composition.txt
  conditional_command.txt
  literal_for_policy.txt
  guarded_loop_policy.txt
  malformed.txt
  paths.txt
  policy_features.txt
  quoted_bytes.txt
  redirections.txt
  substitution.txt)

# Broader seeds remain available to the long-running fuzzer. Prefer targeted
# regression inputs over overlapping examples in the bounded smoke corpus.
set(SHELLCLAVE_SHELLSPLIT_SMOKE_SEEDS
  arithmetic_expansion_status.txt
  associative_array_stream.txt
  background_operator.txt
  backtick_substitution_quotes.txt
  case_arithmetic_process_loop.txt
  composition.txt
  compound_expansions.txt
  conditional_command.txt
  control_features.txt
  document_content_bytes.txt
  document_env_names.txt
  document_identity_capacity.txt
  draft_incomplete_fifo_heredoc.txt
  draft_invalid_retained_heredoc.txt
  draft_unsupported_retained_redirect.txt
  empty_commands.txt
  function_definition.txt
  glob_forms.txt
  heredoc.txt
  leading_boolean.txt
  line_continuation.txt
  literal_for_graph.txt
  live_parameter_redirection.txt
  long_pipeline.txt
  loop_redirection.txt
  malformed.txt
  nested_dataflow.txt
  nested_guarded_loops.txt
  nested_substitution_quotes.txt
  parameter_operators.txt
  process_substitution_multiple.txt
  quoted_heredoc.txt
  sair_affix_relations.txt
  sair_conditional_transfer.txt
  sair_constant_arithmetic.txt
  sair_dynamic_header.txt
  sair_correlated_selectors.txt
  sair_discovered_values.txt
  sair_correlated_presence.txt
  sair_abstract_compositions.txt
  sair_case_general_patterns.txt
  sair_case_abstract_union.txt
  sair_dynamic_predicate.txt
  sair_elif_break_both.txt
  sair_nested_replay.txt
  sair_pattern_replacements.txt
  sair_finite_selectors.txt
  sair_replay_failure.txt
  sair_replay_stage_limit.txt
  sair_signed_numeric.txt
  sair_unknown_replacement_guard.txt
  select_loop.txt
  tab_heredoc.txt
  tokenizer_deferred_gaps.txt
  tokenizer_raw_trivia.txt
  unclosed_arithmetic.txt
  unclosed_backtick.txt)

set(SHELLCLAVE_SHELLTYPE_SMOKE_SEEDS
  learner-and-normalize
  learner-v4
  policy-lifecycle
  policy-parameters
  serialized-policy
  stateful-two-policy)
