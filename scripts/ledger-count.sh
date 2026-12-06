#!/usr/bin/env bash
#
# Count the requirements ledger by its own rule, and fail if the header disagrees.
#
# The header ("64/77 已实现") is a claim written by hand; the rows are the fact. They drifted once —
# the header said 63 while the rows said 64 — and nothing noticed, because a number nobody recounts
# is a number that quietly stops being true.
#
#   bash scripts/ledger-count.sh
set -euo pipefail
cd "$(dirname "$0")/.."

total=$(grep -cE '^\| R[0-9]' docs/requirements.md || true)
done=$(grep -E '^\| R[0-9]' docs/requirements.md | grep -cE '已实现|已关闭' || true)
counted="${done}/${total}"
header=$(grep -oE '[0-9]+/[0-9]+ 已实现' docs/requirements.md | head -1 | cut -d' ' -f1)

echo "rows: ${counted}   header: ${header:-（未找到）}"
if [ "${counted}" != "${header}" ]; then
  echo "::error::the header count and the rows disagree — recount and fix the header"
  exit 1
fi
