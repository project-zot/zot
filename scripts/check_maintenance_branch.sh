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
trap 'rm -f "$source_patches" "$target_patches"; rmdir "$workdir"' EXIT

# Include merge diffs: backporting a merged PR can cherry-pick its combined patch.
git -c diff.renames=false log --format='commit %H' --no-ext-diff --no-textconv \
    --binary -p --diff-merges=first-parent "$source_ref" |
    git patch-id --stable | cut -d ' ' -f 1 | sort -u > "$source_patches"
git -c diff.renames=false log --first-parent --format='commit %H' --no-ext-diff --no-textconv \
    --binary -p --diff-merges=first-parent "$base_ref..$target_ref" |
    git patch-id --stable > "$target_patches"

missing=0
while read -r patch commit; do
    if ! grep -Fxq "$patch" "$source_patches"; then
        echo "::error::Change not found in $source_ref: $(git show -s --format='%h %s' "$commit")"
        missing=1
    fi
done < "$target_patches"

if [ "$missing" -ne 0 ]; then
    echo "Merge changes into support/v2.1.x first, then merge their backport PRs into main." >&2
    exit 1
fi

echo "All changes in $base_ref..$target_ref have equivalent patches in $source_ref."
