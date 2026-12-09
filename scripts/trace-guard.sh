#!/usr/bin/env bash
# trace-guard — repository hygiene gate for UIAM CE.
#
# Fails (exit 1) if forbidden internal traces appear in tracked content:
#   - any occurrence of internal project names / personal paths / private hosts
#   - brand namespace leaks in Kotlin/Java sources (unilibs coordinates are the
#     sanctioned exception, see exclusions below)
#
# Usage: bash scripts/trace-guard.sh     (run from the repository root)
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

leaks=$( { git grep -InE 'uniscrm|uniclaw|workbuddy|WorkBuddy|lanvige|/Volumes/|codeup|lvscrm|zhenbei-tech|dev@zhenbei|uiam@zhenbei' \
            -- . ':(exclude)LICENSE' ':(exclude)NOTICE' ':(exclude)scripts/trace-guard.sh' ':(exclude).github/workflows/ci.yml' \
  || true; } \
  | grep -viE 'tech\.zhenbei(:|\.unilibs)|includeGroup\("tech\.zhenbei"\)|真北' || true)

brand=$( { git grep -InE 'zhenbei' -- '*.kt' '*.java' '*.kts' \
  || true; } \
  | grep -vE 'tech\.zhenbei(:|\.unilibs)|includeGroup\("tech\.zhenbei"\)|unilibs' || true)

if [[ -n "$leaks" || -n "$brand" ]]; then
  echo "trace-guard: FAILED — internal traces found:"
  echo "$leaks"
  echo "$brand"
  exit 1
fi
echo "trace-guard: clean"
