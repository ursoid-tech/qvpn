#!/bin/sh
# pin transport tree without modifying an existing checkout
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
url=https://github.com/sleepybishop/qlinq.git
revision=6fc20bd1e10e02bd10f07e0eff4e575191ee226f
target=$root/deps/qlinq

if [ ! -e "$target" ]; then
    mkdir -p "$root/deps"
    staging=$(mktemp -d "$root/deps/.qlinq-bootstrap-XXXXXX")
    trap 'rm -rf -- "$staging"' EXIT HUP INT TERM
    git clone --depth 1 --no-checkout "$url" "$staging/qlinq"
    git -C "$staging/qlinq" fetch --depth 1 origin "$revision"
    git -C "$staging/qlinq" checkout --detach "$revision"
    git -C "$staging/qlinq" submodule update --init --recursive --depth 1
    mv -- "$staging/qlinq" "$target"
fi

actual=$(git -C "$target" rev-parse HEAD)
if [ "$actual" != "$revision" ]; then
    printf '%s\n' "deps/qlinq must be at $revision (found $actual); existing checkout was preserved" >&2
    exit 1
fi
submodules=$(git -C "$target" submodule status --recursive)
if printf '%s\n' "$submodules" | LC_ALL=C grep -q '^[+U-]'; then
    printf '%s\n' 'Dependency submodules are missing or differ from their pinned revisions.' >&2
    printf '%s\n' 'Review local changes before running git -C deps/qlinq submodule update --init --recursive.' >&2
    exit 1
fi
if ! git -C "$target" diff --quiet HEAD --ignore-submodules=all; then
    printf '%s\n' 'Tracked qlinq edits found; existing changes were preserved.' >&2
    exit 1
fi
git -C "$target" submodule foreach --quiet --recursive '
    case "$displaypath" in
        deps/quicly/deps/picotls) ;; # validated against recorded patch below
        *) git diff --quiet HEAD --ignore-submodules=all || {
            printf "Tracked edits in %s; existing changes were preserved.\n" "$displaypath" >&2
            exit 1
        } ;;
    esac
'
# apply and verify recorded picotls patch state
python3 "$target/scripts/prepare_picotls.py"
python3 "$target/scripts/prepare_picotls.py" --check
printf '%s\n' "Transport dependency ready at $revision"
