cmake_minimum_required(VERSION 3.20)
if(NOT DEFINED SHELLCLAVE_BASH)
  message(FATAL_ERROR "Missing reference Bash executable")
endif()

# Fixed builtin fixtures check logical field boundaries, never command
# options or application behavior. No analyzed script is executed.
function(check_fields expected source)
  execute_process(
    COMMAND "${CMAKE_COMMAND}" -E env --unset=BASH_ENV --unset=ENV
            --unset=BASHOPTS --unset=SHELLOPTS --unset=POSIXLY_CORRECT
            --unset=BASH_COMPAT --unset=BASH_XTRACEFD "LC_ALL=C" "PATH="
            "${SHELLCLAVE_BASH}" --noprofile --norc -p -c
            "readonly POSIXLY_CORRECT BASH_COMPAT BASH_XTRACEFD LC_ALL; ${source}"
    RESULT_VARIABLE reported ERROR_VARIABLE diagnostic
    OUTPUT_VARIABLE result TIMEOUT 5)
  if(NOT "${reported}" STREQUAL "0" OR NOT "${diagnostic}" STREQUAL "" OR
     NOT "${result}" STREQUAL "${expected}")
    message(FATAL_ERROR
      "Field fixture returned ${reported}, '${result}', expected '${expected}': ${source}\n${diagnostic}")
  endif()
endfunction()

check_fields("<--><-data><tail>" [=[fields='-- -data'; printf '<%s>' $fields tail]=])
check_fields("<-- -data><tail>" [=[fields='-- -data'; printf '<%s>' "$fields" tail]=])
check_fields("<--><-data><tail>" [=[fields=; printf '<%s>' -- $fields -data tail]=])
check_fields("<--><><-data><tail>" [=[fields=; printf '<%s>' -- "$fields" -data tail]=])

# A tail starts in argv, not at a lexical index. Verify that a split
# word crosses that boundary and that a later empty unquoted word vanishes.
check_fields("<right><last>" [=[
  pair='left right'; erase=; set -- -- $pair $erase last
  shift 2; printf '<%s>' "$@"
]=])
check_fields("<literal><pre:fixture><>" [=[
  label=fixture; erase=; set -- -- "$erase" literal "pre:${label}" ""
  shift 2; printf '<%s>' "$@"
]=])

# Fixed scalar-copy fixtures use equal final bytes for unrelated assignments
# and preserve an earlier copy across writes to its source.
check_fields("<before:fixture><fixture>" [=[
  ROOT=fixture; COPY="before:$ROOT"; ROOT=changed
  printf '<%s>' "$COPY" fixture
]=])
check_fields("<first:fixture><second:fresh>" [=[
  ROOT=fixture; COPY="$ROOT"
  for turn in first second; do
    if [[ $turn == second ]]; then COPY=fresh; fi
    printf '<%s>' "$turn:$COPY"
  done
]=])

# A for-list expansion is completed before any body write, including a
# write to the loop target or the variable that supplied a later field.
check_fields("<first><kept>" [=[
  COPY=kept
  for COPY in first "$COPY"; do
    printf '<%s>' "$COPY"
    COPY=changed
  done
]=])
check_fields("<same:early><later:early>" [=[
  COPY=early
  for ITEM in "same:$COPY" "later:$COPY"; do
    printf '<%s>' "$ITEM"
    COPY=late
  done
]=])

# These admitted spellings preserve one exact field. The alternate word
# yields coincident bytes but does not expand the named scalar's contents.
check_fields("<pre:same><next:same><same><fallback>" [=[
  PRIVATE_LABEL=same
  COPY=$PRIVATE_LABEL
  MIX=next:"${PRIVATE_\
LABEL}"
  printf '<%s>' pre:"$COPY" "$MIX" "${PRIVATE_LABEL:+same}" "${UNSET:-fallback}"
]=])

# Distinguish unset, set-empty and nonempty. These are local byte-value
# controls; Shellsplit proves origin independently of matching output bytes.
check_fields("<fallback><fallback><><fallback><same><same>" [=[
  unset SHELLCLAVE_ORIGIN_SAMPLE
  printf '<%s>' "${SHELLCLAVE_ORIGIN_SAMPLE-fallback}" "${SHELLCLAVE_ORIGIN_SAMPLE:-fallback}"
  SHELLCLAVE_ORIGIN_SAMPLE=
  printf '<%s>' "${SHELLCLAVE_ORIGIN_SAMPLE-fallback}" "${SHELLCLAVE_ORIGIN_SAMPLE:-fallback}"
  SHELLCLAVE_ORIGIN_SAMPLE=same
  printf '<%s>' "${SHELLCLAVE_ORIGIN_SAMPLE-fallback}" "${SHELLCLAVE_ORIGIN_SAMPLE:-fallback}"
]=])
check_fields("<first><kept>" [=[
  SAMPLE=kept
  for SAMPLE in first "${SAMPLE:-fallback}"; do
    printf '<%s>' "$SAMPLE"
    SAMPLE=
  done
]=])

# Successful required operators copy their input. The unset-only check
# admits the empty string; the null-sensitive check requires more.
check_fields("<><same><same><ame><sa>" [=[
  COPY=
  printf '<%s>' "${COPY?required}"
  COPY=same
  printf '<%s>' "${COPY:?required}" "${COPY:0}" "${COPY:1}" "${COPY:0:2}"
]=])
check_fields("<same><same><same><><same><samb>" [=[
  COPY=same
  printf '<%s>' "${COPY#}" "${COPY#*}" "${COPY%**}" "${COPY%%*}" "${COPY/a/a}" "${COPY/e/b}"
]=])
check_fields("<first><kept>" [=[
  SAMPLE=kept
  for SAMPLE in first "${SAMPLE:?required}"; do
    printf '<%s>' "${SAMPLE:0}"
    SAMPLE=
  done
]=])

# Positive prefix and last-character slices preserve actual source bytes.
# Zero widths and empty input produce no bytes, even in a retained field.
check_fields("<sa><e><e><><>" [=[
  SAMPLE=same
  printf '<%s>' "${SAMPLE:0:2}" "${SAMPLE: -1}" "${SAMPLE: -1:2}" "${SAMPLE:0:0}" "${SAMPLE: -1:0}"
]=])
check_fields("<prefix:><suffix:><first><ke>" [=[
  SAMPLE=
  printf '<%s>' "prefix:${SAMPLE:0:2}" "suffix:${SAMPLE: -1}"
  SAMPLE=kept
  for SAMPLE in first "${SAMPLE:0:2}"; do
    printf '<%s>' "$SAMPLE"
    SAMPLE=
  done
]=])

# A whole removal can retain bytes or yield an empty but present field.
# These fixtures check value boundaries, not provenance or policy verdicts.
check_fields("<a><><am><>" [=[
  SAMPLE=same
  printf '<%s>' "${SAMPLE: -3:1}" "${SAMPLE: -8:1}" "${SAMPLE:1: -1}" "${SAMPLE:1: -3}"
]=])
check_fields("<same:tail><pre:same><literal:><>" [=[
  SAMPLE=pre:same:tail
  printf '<%s>' "${SAMPLE#pre:}" "${SAMPLE%:tail}" "literal:${SAMPLE##*}" "${SAMPLE%%*}"
]=])
check_fields("<b><><xxxx><L>" [=[
  SAMPLE=aab
  printf '<%s>' "${SAMPLE//a/}"
  SAMPLE=aaaa
  printf '<%s>' "${SAMPLE//a/}" "${SAMPLE//a/x}" "L${SAMPLE//a/}"
]=])

check_fields("<tag:item><item:tag><xby><tag:>" [=[
  SAMPLE=pre:item:tail
  printf '<%s>' "tag:${SAMPLE%:tail}" >/dev/null
  SAMPLE=pre:item
  printf '<%s>' "tag:${SAMPLE#pre:}"
  SAMPLE=item:old
  printf '<%s>' "${SAMPLE%:old}:tag"
  SAMPLE=aba
  printf '<%s>' x${SAMPLE//a/}y "tag:${SAMPLE##*}"
]=])

check_fields("<xbx><xxx><tag:xbx><tag:xxx>" [=[
  SAMPLE=aba
  printf '<%s>' "${SAMPLE//a/x}"
  OTHER=aaa
  printf '<%s>' "${OTHER//a/x}" "tag:${SAMPLE//a/x}" "tag:${OTHER//a/x}"
]=])

check_fields("<x:value><x:value>" [=[
  KEY=prefix:value
  unset U
  printf '<%s>' "${U+x}${U-x}:${KEY#prefix:}"
  U=
  printf '<%s>' "${U+x}${U-x}:${KEY#prefix:}"
]=])

check_fields("<xy:value><xy:value><xy:value><xy:value>" [=[
  KEY=prefix:value
  unset U V
  printf '<%s>' "${U+x}${U-x}${V+y}${V-y}:${KEY#prefix:}"
  U=
  printf '<%s>' "${U+x}${U-x}${V+y}${V-y}:${KEY#prefix:}"
  unset U
  V=
  printf '<%s>' "${U+x}${U-x}${V+y}${V-y}:${KEY#prefix:}"
  U=
  printf '<%s>' "${U+x}${U-x}${V+y}${V-y}:${KEY#prefix:}"
]=])

check_fields("<first><x:value>" [=[
  KEY=prefix:value
  unset U
  for ITEM in first "${U+x}${U-x}:${KEY#prefix:}"; do
    KEY=
    U=
    printf '<%s>' "$ITEM"
  done
]=])
