#!/usr/bin/env bash
set -euo pipefail

checker=$(git rev-parse --show-toplevel)/scripts/check_maintenance_branch.sh
workdir=$(mktemp -d)
trap 'rm -rf "$workdir/repo"; rmdir "$workdir"' EXIT
git init --bare --quiet "$workdir/repo"
export GIT_DIR="$workdir/repo"
export GIT_AUTHOR_NAME=Test GIT_COMMITTER_NAME=Test
export GIT_AUTHOR_EMAIL=test@example.invalid GIT_COMMITTER_EMAIL=test@example.invalid
export GIT_AUTHOR_DATE='2026-01-01T00:00:00Z' GIT_COMMITTER_DATE='2026-01-01T00:00:00Z'

tree() {
    local blob
    blob=$(printf '%b' "$1" | git hash-object -w --stdin)
    printf '100644 blob %s\tfile\n' "$blob" | git mktree
}

commit() {
    local tree_id=$1 message=$2
    shift 2
    git commit-tree "$tree_id" -m "$message" "$@"
}

expect_status() {
    local expected=$1 status=0
    shift
    bash "$checker" "$@" || status=$?
    if [ "$status" -ne "$expected" ]; then
        echo "Expected exit $expected, got $status: $*" >&2
        exit 1
    fi
}

base_tree=$(tree 'base\n')
base=$(commit "$base_tree" base)
change_tree=$(tree 'base\nchange\n')
source=$(commit "$change_tree" source -p "$base")
ported=$(commit "$change_tree" ported -p "$base")

expect_status 0 "$base" "$base"
expect_status 1 "$base" "$source"
expect_status 0 "$source" "$ported" "$base"
expect_status 0 "$ported" "$source"

unrelated_tree=$(tree 'base\nunrelated\n')
unrelated=$(commit "$unrelated_tree" unrelated -p "$base")
expect_status 1 "$source" "$unrelated" "$base"

combined_tree=$(tree 'base\nchange\nsecond change\n')
second=$(commit "$combined_tree" second -p "$source")
merged=$(commit "$combined_tree" merged -p "$base" -p "$second")
combined_port=$(commit "$combined_tree" combined-port -p "$base")
expect_status 0 "$merged" "$combined_port" "$base"
expect_status 0 "$combined_port" "$merged"
expect_status 0 "$combined_port" "$second"

main_only_tree=$(tree 'base\nchange\nsecond change\nmain-only\n')
main_only=$(commit "$main_only_tree" main-only -p "$combined_port")
expect_status 0 "$main_only" "$second"
unported_tree=$(tree 'base\nchange\nsecond change\nunported\n')
unported=$(commit "$unported_tree" unported -p "$second")
expect_status 1 "$combined_port" "$unported"

rebased_second=$(commit "$combined_tree" rebased-second -p "$ported")
expect_status 0 "$second" "$rebased_second" "$base"
expect_status 0 "$rebased_second" "$second"

# A merge-only resolution must not bypass the main PR check.
resolution_tree=$(tree 'base\nchange\nresolution\n')
resolution=$(commit "$resolution_tree" resolution -p "$base" -p "$source")
expect_status 1 "$source" "$resolution" "$base"

empty=$(commit "$base_tree" empty -p "$base")
expect_status 0 "$source" "$empty" "$base"

binary_tree=$(tree '\0binary\n')
binary_source=$(commit "$binary_tree" binary-source -p "$base")
binary_port=$(commit "$binary_tree" binary-port -p "$base")
expect_status 0 "$binary_source" "$binary_port" "$base"

reorder_base_tree=$(tree 'one\ntwo\nthree\nfour\nfive\nsix\nseven\n')
reorder_base=$(commit "$reorder_base_tree" reorder-base -p "$base")
first_edit_tree=$(tree 'ONE\ntwo\nthree\nfour\nfive\nsix\nseven\n')
first_edit=$(commit "$first_edit_tree" first-edit -p "$reorder_base")
second_edit_tree=$(tree 'one\ntwo\nTHREE\nfour\nfive\nsix\nseven\n')
second_edit=$(commit "$second_edit_tree" second-edit -p "$reorder_base")
both_edits_tree=$(tree 'ONE\ntwo\nTHREE\nfour\nfive\nsix\nseven\n')
source_edits=$(commit "$both_edits_tree" source-edits -p "$first_edit")
reordered_edits=$(commit "$both_edits_tree" reordered-edits -p "$second_edit")
expect_status 0 "$source_edits" "$reordered_edits" "$reorder_base"
expect_status 0 "$reordered_edits" "$source_edits"

maintenance_tree=$(tree 'maintenance\n')
maintenance=$(commit "$maintenance_tree" maintenance -p "$base")
different_space_tree=$(tree 'main tenance\n')
different_space=$(commit "$different_space_tree" different-space -p "$base")
expect_status 1 "$maintenance" "$different_space" "$base"
expect_status 1 "$different_space" "$maintenance" "$base"

main_first_tree=$(tree 'one\ntwo\nthree\nFOUR\nfive\nsix\nseven\n')
main_first=$(commit "$main_first_tree" main-first -p "$reorder_base")
main_second_tree=$(tree 'one\ntwo\nthree\nFOUR\nfive\nsix\nSEVEN\n')
main_second=$(commit "$main_second_tree" main-second -p "$main_first")
updated_tree=$(git merge-tree --write-tree "$first_edit" "$main_second")
updated=$(commit "$updated_tree" updated -p "$first_edit" -p "$main_second")
expect_status 0 "$first_edit" "$updated" "$main_second"

updated_resolution_tree=$(tree 'ONE\nunsupported\nthree\nFOUR\nfive\nsix\nSEVEN\n')
updated_resolution=$(commit "$updated_resolution_tree" updated-resolution -p "$first_edit" -p "$main_second")
expect_status 1 "$first_edit" "$updated_resolution" "$main_second"

expect_status 2 "$source"
expect_status 128 nonexistent "$ported" "$base"
echo "Maintenance branch checks passed."
