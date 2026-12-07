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
while read -r commit parent1 parent2 other_parents; do
    if [ -n "$parent2" ] && [ -z "$other_parents" ]; then
        # A clean update-branch merge adds no PR changes beyond its non-base parents.
        if merge_output=$(git merge-tree --write-tree "$parent1" "$parent2"); then
            if [ "${merge_output%%$'\n'*}" = "$(git rev-parse "$commit^{tree}")" ]; then
                continue
            fi
        else
            status=$?
            if [ "$status" -ne 1 ]; then
                echo "::error::Cannot examine merge $commit" >&2
                exit "$status"
            fi
        fi
    fi
    git -c diff.renames=false show --format='commit %H' --no-ext-diff --no-textconv \
        --binary -p --unified=0 --diff-merges=first-parent "$commit" |
        git patch-id --verbatim >> "$target_patches"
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
    for ((start = 0; start < end; start++)); do
        if [ "${reachable[start]}" -ne 1 ]; then
            continue
        fi
        ancestors=1
        for ((index = start; index < end; index++)); do
            if git merge-base --is-ancestor "${commits[index]}" "${commits[end]}"; then
                continue
            else
                status=$?
                if [ "$status" -ne 1 ]; then
                    exit "$status"
                fi
                ancestors=0
                break
            fi
        done
        if [ "$ancestors" -eq 0 ]; then
            continue
        fi
        patch=$(git -c diff.renames=false diff --no-ext-diff --no-textconv \
            --binary --unified=0 "${commits[start]}^" "${commits[end]}" |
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
