#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 1 ] || [ -z "$1" ]; then
    echo "Usage: $0 <source-branch>" >&2
    exit 2
fi

if [ "$1" = main ]; then
    echo "::error::Rename the source branch before merging into support/v2.1.x; Backport Action excludes source branches named main, including fork branches." >&2
    exit 1
fi
