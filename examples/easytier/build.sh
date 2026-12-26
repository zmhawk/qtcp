#!/bin/sh
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
upstream=https://github.com/EasyTier/EasyTier.git
revision=f7d6fc8787a89407ea69a82c8570928bce96fc5f
patched_tree=f22589b5be3f0ba62d91811ec157069b254f3b09
checkout=".upstream/easytier-$(printf '%s' "$patched_tree" | cut -c1-8)"
patch="$(pwd)/patches/easytier-qtcp.patch"
expected_patch=01e09bf545dfe36d527631f9c5bbf0c4a8f79f04
test "$(git hash-object "$patch")" = "$expected_patch" || {
    echo "EasyTier patch does not match the pinned source tree" >&2
    exit 1
}

verify_checkout() {
    test "$(git -C "$1" rev-parse HEAD)" = "$revision" &&
    test "$(git -C "$1" write-tree)" = "$patched_tree" &&
    git -C "$1" diff --quiet -- &&
    test -z "$(git -C "$1" ls-files --others --exclude-standard)"
}

if [ ! -d "$checkout" ]; then
    mkdir -p .upstream
    lock="$checkout.lock"
    mkdir "$lock" 2>/dev/null || { echo "EasyTier dependency preparation is already running (or interrupted): $lock" >&2; exit 1; }
    temporary=
    trap 'test -z "$temporary" || rm -rf -- "$temporary"; rmdir "$lock"' EXIT
    trap 'exit 1' HUP INT TERM
    temporary=$(mktemp -d .upstream/easytier-preparing.XXXXXX)
    git -C "$temporary" init -q
    git -C "$temporary" config core.autocrlf false
    git -C "$temporary" fetch --depth=1 --no-tags "$upstream" "$revision"
    git -C "$temporary" checkout -q --detach FETCH_HEAD
    test "$(git -C "$temporary" rev-parse HEAD)" = "$revision"
    git -C "$temporary" apply --index "$patch"
    verify_checkout "$temporary" || { echo "EasyTier patched tree verification failed" >&2; exit 1; }
    if [ ! -d "$checkout" ]; then
        mv -- "$temporary" "$checkout"
        temporary=
    fi
    test -z "$temporary" || rm -rf -- "$temporary"
    rmdir "$lock"
    trap - EXIT HUP INT TERM
fi

verify_checkout "$checkout" || {
    echo "EasyTier dependency does not match the pinned patched tree: $checkout" >&2
    exit 1
}
if [ "${1:-}" = "--prepare" ]; then
    test "$#" = 1
    exit 0
fi
if [ "$#" = 0 ]; then set -- build --release; fi
exec cargo "$@" --locked --target-dir target
