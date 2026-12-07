#!/usr/bin/env bash
set -euo pipefail

checker=$(git rev-parse --show-toplevel)/scripts/check_main_only_exception.sh
export MOCK_LABEL=false MOCK_APPROVER=maintainer MOCK_PERMISSION=write MOCK_API_STATUS=0
gh() {
    if [ "$MOCK_API_STATUS" -ne 0 ]; then
        echo "API request failed" >&2
        return "$MOCK_API_STATUS"
    fi
    case "$*" in
        *'/events '*)
            printf 'previous-actor\n%s\n' "$MOCK_APPROVER"
            ;;
        *'/collaborators/'*)
            if [[ "$*" != *"/collaborators/$MOCK_APPROVER/permission"* ]]; then
                echo "Wrong label actor selected" >&2
                return 1
            fi
            echo "$MOCK_PERMISSION"
            ;;
        *)
            echo "$MOCK_LABEL"
            ;;
    esac
}
export -f gh

expect_result() {
    local expected_status=$1 expected_output=$2 status=0 output
    output=$(bash "$checker" example/repo 42) || status=$?
    if [ "$status" -ne "$expected_status" ] || [ "$output" != "$expected_output" ]; then
        echo "Expected status $expected_status/output '$expected_output', got $status/'$output'" >&2
        exit 1
    fi
}

expect_result 0 false
MOCK_LABEL=true
for MOCK_PERMISSION in write maintain admin; do
    expect_result 0 true
done
for MOCK_PERMISSION in read triage none null; do
    expect_result 1 ''
done
MOCK_APPROVER=''
expect_result 1 ''
MOCK_LABEL=null
expect_result 1 ''
MOCK_API_STATUS=4
expect_result 4 ''
echo "Main-only exception checks passed."
