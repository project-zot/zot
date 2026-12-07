#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 2 ]; then
    echo "Usage: $0 <owner/repository> <pr-number>" >&2
    exit 2
fi

repository=$1
pr_number=$2
has_label=$(gh api "repos/$repository/issues/$pr_number" \
    --jq 'any(.labels[]; .name == "main-only")')
if [ "$has_label" = false ]; then
    echo false
    exit 0
fi
if [ "$has_label" != true ]; then
    echo "::error::Cannot determine whether PR $pr_number has the main-only label." >&2
    exit 1
fi

approver=$(gh api --paginate "repos/$repository/issues/$pr_number/events" \
    --jq '.[] | select(.event == "labeled" and .label.name == "main-only") | .actor.login' |
    tail -n 1)
if [ -z "$approver" ] || [ "$approver" = null ]; then
    echo "::error::Cannot identify who applied the main-only label." >&2
    exit 1
fi
permission=$(gh api "repos/$repository/collaborators/$approver/permission" --jq '.permission')
case "$permission" in
    admin|maintain|write)
        echo "::notice::Main-only exception approved by $approver ($permission)." >&2
        echo true
        ;;
    *)
        echo "::error::The main-only label must be applied by a maintainer with write, maintain, or admin permission; $approver has $permission." >&2
        exit 1
        ;;
esac
