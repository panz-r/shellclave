#!/bin/bash
# verify-push must refuse a staged submodule revision: the stamp names HEAD,
# so the tests must not have run against a dependency that HEAD does not
# record. The function is taken from the script itself.
set -eu

[ $# -eq 2 ] || { echo "usage: $0 <work-directory> <verify-push>" >&2; exit 2; }
work=$(mkdir -p "$1" && cd "$1" && pwd)
script=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
rm -rf "$work"
mkdir -p "$work"
function_text=$(sed -n '/^require_clean_sources() {/,/^}/p' "$script")
[ -n "$function_text" ] || { echo "FAIL: function not found" >&2; exit 1; }

export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.invalid
export GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.invalid
g() { git -c protocol.file.allow=always -c init.defaultBranch=main "$@"; }

g init -q "$work/dep"
(cd "$work/dep" && echo a > f && g add f && g commit -q -m A)
revision_a=$(g -C "$work/dep" rev-parse HEAD)
(cd "$work/dep" && echo b > f && g commit -q -am B)
revision_b=$(g -C "$work/dep" rev-parse HEAD)

g init -q "$work/super"
cd "$work/super"
g submodule -q add "$work/dep" dep
g -C dep checkout -q "$revision_a"
g add .gitmodules dep
g commit -q -m "record A"

check() {
    ( eval "$function_text"; require_clean_sources ) >/dev/null 2>&1
}

status=0
check || { echo "FAIL: the recorded revision was refused" >&2; status=1; }

# Revision B staged and checked out: clean for every other check.
g -C dep checkout -q "$revision_b"
g add dep
if check; then
    echo "FAIL: a staged submodule revision was accepted" >&2
    status=1
fi
# Restore a genuinely clean tree before injecting only the git failure.
g -C dep checkout -q "$revision_a"
g add dep
check || { echo "FAIL: restored recorded revision was refused" >&2; status=1; }

if (
    git() {
        if [ "$1" = submodule ] && [ "$2" = status ]; then
            return 42
        fi
        command git "$@"
    }
    eval "$function_text"
    require_clean_sources
) >/dev/null 2>&1; then
    echo "FAIL: failed submodule status was accepted" >&2
    status=1
fi

# Execute the actual foreach predicate with a status command that fails. The
# wrapper changes no other check and leaves the working tree clean.
if (
    git() {
        if [ "$1" = submodule ] && [ "$2" = foreach ]; then
            (
                predicate=${!#}
                git() { return 42; }
                eval "$predicate"
            )
        else
            command git "$@"
        fi
    }
    eval "$function_text"
    require_clean_sources
) >/dev/null 2>&1; then
    echo "FAIL: failed submodule worktree status was accepted" >&2
    status=1
fi
# A replacement commit makes ordinary Git status consider different bytes
# clean under the original commit's object ID. Certification must ignore it.
# verify-push exports this setting to CTest. Enable replacements for the
# fixture so the check must disable them itself.
unset GIT_NO_REPLACE_OBJECTS
g init -q "$work/replaced"
cd "$work/replaced"
echo original > source
g add source
g commit -q -m original
original=$(g rev-parse HEAD)
echo replacement > source
g commit -q -am replacement
replacement=$(g rev-parse HEAD)
g replace "$original" "$replacement"
g update-ref HEAD "$original"
[ "$(g rev-parse HEAD)" = "$original" ]
[ "$(cat source)" = replacement ]
replacement_status=$(g status --porcelain)
if [ -n "$replacement_status" ]; then
    echo "FAIL: the replacement ref did not make the fixture appear clean" >&2
    exit 1
fi
if check; then
    echo "FAIL: a replacement commit concealed modified sources" >&2
    status=1
fi
g replace -d "$original" >/dev/null
g restore --source="$original" --staged --worktree source
check || { echo "FAIL: original source tree was refused" >&2; status=1; }
# Git applies configured clean filters before diffing. The raw bytes built
# by the compiler can differ from the committed blob even with no diff.
g init -q "$work/filtered"
cd "$work/filtered"
g config filter.review.clean 'sed s/modified-by-filter/original/'
printf 'source filter=review\n' > .gitattributes
printf 'original\n' > source
printf 'unusual name\n' > $'line\nbreak'
ln -s source link
g add .
g commit -qm 'filtered source'
check || { echo "FAIL: pristine filtered worktree was refused" >&2; status=1; }
printf 'modified-by-filter\n' > source
g diff --quiet
if check; then
    echo "FAIL: clean filter concealed modified source bytes" >&2
    status=1
fi
printf 'original\n' > source
check || { echo "FAIL: restored filtered source was refused" >&2; status=1; }
# A smudged checkout can have matching index stat data too, so both root
# and submodule status may report clean despite different raw bytes.
g init -q "$work/filtered-super"
cd "$work/filtered-super"
g submodule -q add "$work/filtered" dep
g add .
g commit -qm 'record filtered dependency'
g -C dep config filter.review.clean 'sed s/modified-by-filter/original/'
g -C dep config filter.review.smudge 'sed s/original/modified-by-filter/'
rm dep/source
g -C dep checkout -- source
[ "$(cat dep/source)" = modified-by-filter ]
[ -z "$(g -C dep status --porcelain)" ]
g diff --quiet --ignore-submodules=none
if check; then
    echo "FAIL: smudge filter concealed modified dependency bytes" >&2
    status=1
fi
g -C dep config --unset filter.review.smudge
rm dep/source
g -C dep checkout -- source
check || { echo "FAIL: restored filtered dependency was refused" >&2; status=1; }
# core.filemode=false suppresses mode differences in Git status, but
# the executable bit affects the actual scripts used by verification.
g init -q "$work/filemode"
cd "$work/filemode"
printf '#!/bin/sh\nexit 0\n' > executable
chmod 755 executable
g add executable
g commit -qm 'executable source'
g config core.filemode false
chmod 644 executable
g diff --quiet
if check; then
    echo "FAIL: core.filemode concealed changed executable mode" >&2
    status=1
fi
chmod 755 executable
check || { echo "FAIL: restored executable mode was refused" >&2; status=1; }
# Git can trust the exit code of an external diff driver, even
# for --quiet. An external driver returning 0 must not make a staged
# revision appear identical to HEAD. Older Git also must refuse it.
g init -q "$work/external-diff"
cd "$work/external-diff"
printf 'original\n' > source
g add source
g commit -qm 'original source'
g config diff.external true
g config diff.trustExitCode true
check || { echo "FAIL: pristine external-diff worktree was refused" >&2; status=1; }
printf 'staged\n' > source
g add source
if check; then
    echo "FAIL: trusted external diff concealed a staged revision" >&2
    status=1
fi
g restore --source=HEAD --staged --worktree source
check || { echo "FAIL: restored external-diff source was refused" >&2; status=1; }
exit "$status"
