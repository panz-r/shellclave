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
exit "$status"
