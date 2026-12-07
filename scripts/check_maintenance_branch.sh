#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then
    echo "Usage: $0 <source-ref> <target-ref> [base-ref]" >&2
    exit 2
fi

source_ref=$1
target_ref=$2
base_ref=${3:-$(git merge-base "$source_ref" "$target_ref")}
for ref in "$source_ref" "$target_ref" "$base_ref"; do
    git rev-parse --verify "$ref^{commit}" > /dev/null
done

workdir=$(mktemp -d)
source_patches="$workdir/source-patches"
target_patches="$workdir/target-patches"
target_history="$workdir/target-history"
trap 'rm -f "$source_patches" "$target_patches" "$target_history"; rmdir "$workdir"' EXIT

# Include merge diffs: backporting a merged PR can cherry-pick its combined patch.
git -c diff.renames=false log --format='commit %H' --no-ext-diff --no-textconv \
    --binary -p --unified=0 --diff-merges=first-parent "$source_ref" |
    git patch-id --verbatim | cut -d ' ' -f 1 | sort -u > "$source_patches"
git rev-list --reverse --topo-order --parents "$base_ref..$target_ref" > "$target_history"
touch "$target_patches"
declare -A normalized_trees=()
normalize_tree() {
    local ref=$1 merge_output status
    if [ -z "${normalized_trees[$ref]:-}" ]; then
        # Put grouped comparisons on the same base without discarding PR edits.
        if merge_output=$(git merge-tree --write-tree -X ours "$ref" "$base_ref"); then
            normalized_trees[$ref]=${merge_output%%$'\n'*}
        else
            status=$?
            echo "::error::Cannot exclude base changes from $ref: $merge_output" >&2
            exit "$status"
        fi
    fi
    normalized_tree=${normalized_trees[$ref]}
}

parent_trees=()
commit_trees=()
while read -r commit parent1 parent2 other_parents; do
    normalize_tree "$parent1"
    parent_tree=$normalized_tree
    normalize_tree "$commit"
    diff_parent=$parent_tree
    diff_commit=$normalized_tree
    if [ -z "$parent2" ]; then
        # Ordinary commits already exclude changes imported by earlier merges.
        diff_parent=$parent1
        diff_commit=$commit
    fi
    patch=$(git -c diff.renames=false diff --no-ext-diff --no-textconv \
        --binary --unified=0 "$diff_parent" "$diff_commit" |
        git patch-id --verbatim | cut -d ' ' -f 1)
    if [ -n "$patch" ]; then
        printf '%s %s\n' "$patch" "$commit" >> "$target_patches"
        parent_trees+=("$parent_tree")
        commit_trees+=("$normalized_tree")
    fi
done < "$target_history"

patches=()
commits=()
while read -r patch commit; do
    patches+=("$patch")
    commits+=("$commit")
done < "$target_patches"

# Match a sequence of target commits to a source squash without requiring equal branch trees.
reachable=(1)
for ((end = 0; end < ${#commits[@]}; end++)); do
    reachable[end + 1]=0
    if [ "${reachable[end]}" -eq 1 ] && grep -Fxq "${patches[end]}" "$source_patches"; then
        reachable[end + 1]=1
        continue
    fi
    earliest_ancestor=$end
    for ((index = end - 1; index >= 0; index--)); do
        if git merge-base --is-ancestor "${commits[index]}" "${commits[end]}"; then
            earliest_ancestor=$index
        else
            status=$?
            if [ "$status" -ne 1 ]; then
                exit "$status"
            fi
            break
        fi
    done
    for ((start = earliest_ancestor; start < end; start++)); do
        if [ "${reachable[start]}" -ne 1 ]; then
            continue
        fi
        patch=$(git -c diff.renames=false diff --no-ext-diff --no-textconv \
            --binary --unified=0 "${commits[start]}^" "${commits[end]}" |
            git patch-id --verbatim | cut -d ' ' -f 1)
        if [ -z "$patch" ] || grep -Fxq "$patch" "$source_patches"; then
            reachable[end + 1]=1
            break
        fi
        patch=$(git -c diff.renames=false diff --no-ext-diff --no-textconv \
            --binary --unified=0 "${parent_trees[start]}" "${commit_trees[end]}" |
            git patch-id --verbatim | cut -d ' ' -f 1)
        if [ -z "$patch" ] || grep -Fxq "$patch" "$source_patches"; then
            reachable[end + 1]=1
            break
        fi
    done
done

if [ "${reachable[${#commits[@]}]}" -ne 1 ]; then
    covered=0
    for ((index = 1; index < ${#reachable[@]}; index++)); do
        if [ "${reachable[index]}" -eq 1 ]; then
            covered=$index
        fi
    done
    for ((index = covered; index < ${#commits[@]}; index++)); do
        if ! grep -Fxq "${patches[index]}" "$source_patches"; then
            echo "::error::Unmatched change in $source_ref: $(git show -s --format='%h %s' "${commits[index]}")"
        fi
    done
    echo "Merge changes into support/v2.1.x first, then merge their backport PRs into main." >&2
    exit 1
fi

echo "All changes in $base_ref..$target_ref have equivalent patches in $source_ref."
