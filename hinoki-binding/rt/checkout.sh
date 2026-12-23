#!/usr/bin/env bash
# Fetches a few folders of a GitHub repository at one commit into build/, unless they are there.
#
#   rt/checkout.sh <folder in build/> <owner/repository> <commit> <patch, or ''> <path>...
#
# For crates that cargo can't take from git itself: it would fetch their repositories' submodules
# too, or read a workspace they don't build in on their own.
set -euo pipefail
cd "$(dirname "$0")/.."

there=build/$1 repository=$2 commit=$3 patch=$4
shift 4
stamp="$commit $* $([ -z "$patch" ] || shasum -a 256 < "$patch")"
if [ "$(cat "$there/fetched" 2>/dev/null)" = "$stamp" ]; then
    exit 0
fi
mkdir -p "$there"
git -C "$there" init -q
git -C "$there" sparse-checkout set --no-cone "$@"
git -C "$there" fetch -q --depth 1 --filter=blob:none "https://github.com/$repository.git" "$commit"
git -C "$there" checkout -q --force FETCH_HEAD
if [ -n "$patch" ]; then
    git -C "$there" apply "$PWD/$patch"
fi
echo "$stamp" > "$there/fetched"
