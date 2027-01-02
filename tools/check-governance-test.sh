#!/usr/bin/env bash
# Tests of governance/check-governance.sh in a scratch copy of the tree: the unchanged tree passes,
# and each planted defect makes the check fail for the intended reason.
set -euo pipefail
cd "$(dirname "$0")/.."
box=$(mktemp -d)
trap 'rm -rf -- "$box"' EXIT
tree=$box/tree
wf=.github/workflows/governance.yml
# Only this repository's own settings and names count.
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@localhost GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@localhost
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GOVERNANCE_APPROVED

mkdir "$tree"
cp -R ./*.md ./*.txt ./*.toml LICENSE NOTICE Makefile .github governance docs packages tools "$tree"/
git -C "$tree" init -q
git -C "$tree" add -A
git -C "$tree" commit -qm base
base=$(git -C "$tree" rev-parse HEAD)
fail=0

# passes CASE [ARG...]: the check of the tree passes.
passes() {
    local name=$1; shift
    if ! sh "$tree/governance/check-governance.sh" "$@" > "$box/log" 2>&1; then
        echo "check-governance-test: $name: the check failed" >&2; cat "$box/log" >&2; fail=1
    fi
}
# fails CASE TEXT [ARG...]: the check fails and says TEXT.
fails() {
    local name=$1 text=$2; shift 2
    if sh "$tree/governance/check-governance.sh" "$@" > "$box/log" 2>&1; then
        echo "check-governance-test: $name: the check passed" >&2; fail=1
    elif ! grep -qF -- "$text" "$box/log"; then
        echo "check-governance-test: $name: another reason than \"$text\"" >&2; cat "$box/log" >&2; fail=1
    fi
}
# workflow CASE TEXT SED: the workflow changed by SED is refused with TEXT.
workflow() {
    sed "$3" "$wf" > "$tree/$wf"
    if cmp -s "$wf" "$tree/$wf"; then echo "check-governance-test: $1: nothing was planted" >&2; fail=1; fi
    fails "$1" "$2"
    cp "$wf" "$tree/$wf"
}
# changes CASE FILE: a pull request that adds FILE needs the maintainer's label, and passes with it.
changes() {
    git -C "$tree" checkout -q --detach "$base"
    mkdir -p "$(dirname "$tree/$2")"
    printf 'This file may only strengthen the root [policy](%s).\n' "$(realpath -m --relative-to="$tree/$(dirname "$2")" "$tree/AGENTS.md")" > "$tree/$2"
    git -C "$tree" add -A
    git -C "$tree" commit -qm "$1"
    fails "$1" "set the label governance-approved" --pr "$base" HEAD
    GOVERNANCE_APPROVED=true passes "$1, with the label" --pr "$base" HEAD
    git -C "$tree" checkout -q --detach "$base"
}

passes "the unchanged tree"
passes "the unchanged tree, as a pull request" --pr "$base" HEAD
workflow "write in double quotes" "no write permission" 's/^  contents: read/  contents: "write"/'
workflow "write in single quotes" "no write permission" "s/^  contents: read/  contents: 'write'/"
workflow "permissions in braces" "permissions must be a block" 's/^permissions:/permissions: { contents: read }/; /^  contents: read/d'
workflow "write in braces" "no write permission" 's/^permissions:/permissions: { contents: read, issues: write }/; /^  contents: read/d'
workflow "an action in braces" "not pinned" 's/^      - uses: .*/      - { name: Checkout, uses: actions\/checkout@v4 }/; /^        with:/,/persist-credentials/d'
changes "a policy file in a folder with an accent" "packages/caf$(printf '\303\251')/AGENTS.md"
changes "a policy file in a folder with a quote" 'packages/a"b/AGENTS.md'

[ "$fail" = 0 ] || exit 1
echo "check-governance-test: ok"
