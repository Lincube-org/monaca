#!/usr/bin/env bash
#
# Every count in the docs must match the thing it counts.
#
# Three numbers drifted in this repository within one stage: the ledger header said 63 while the rows
# said 64; the deploy verification was quoted at 45, 56, 63, 67 and 70 as suites were added; the
# runbook still said "five suites" when there were nine. None of these was caught by reading.
#
#   bash scripts/check-doc-numbers.sh
set -uo pipefail
cd "$(dirname "$0")/.."

fail=0
note() { echo "  $1"; }
bad() { echo "::error::$1"; fail=1; }

# --- the ledger -------------------------------------------------------------------------------
total=$(grep -cE '^\| R[0-9]' docs/requirements.md || true)
done_rows=$(grep -E '^\| R[0-9]' docs/requirements.md | grep -cE '已实现|已关闭' || true)
echo "ledger: $done_rows/$total"
while IFS=: read -r file line text; do
  case "$file" in
    *-20[0-9][0-9]-[0-9][0-9]-[0-9][0-9].md) continue ;;   # a dated snapshot is history
  esac
  claimed=$(echo "$text" | grep -oE '[0-9]+/[0-9]+' | head -1)
  [ "$claimed" = "$done_rows/$total" ] || bad "$file:$line says $claimed, rows say $done_rows/$total"
done < <(grep -rnE '[0-9]+/[0-9]+ (已实现|completed)' docs/*.md) || true

# --- the deploy verification suite count ------------------------------------------------------
suites=$(grep -c '^run "' scripts/probes/verify-deploy.sh || true)
echo "deploy verification: $suites suites"
# Dated snapshots (`*-2026-12-06.md`) record what was true on that day; changing them to match
# today would be rewriting history. Only the living documents are checked.
living() { ls docs/*.md | grep -vE '^docs/[a-z-]+-[0-9]{4}-[0-9]{2}-[0-9]{2}\.md$'; }
for file in $(living); do
  # "across N suites" and "N suites, one verdict" are the two phrasings that appear.
  # Numbers can be written as words, and "Five suites" slipped past a digits-only check.
  # Case-insensitive: the runbook wrote "Nine suites" with a capital N, which a lowercase pattern
  # missed even after the digits-only hole was closed.
  # Words, and the "twenty-three" form the docs actually use. The leading space matters: a hyphenated
  # compound must be read as one number, and an unhandled word must not leave `n` unset (with `set -u`
  # that aborted the whole guard the first time a compound appeared).
  words=$(grep -oiE '(^| )(twenty-)?(one|two|three|four|five|six|seven|eight|nine|ten) suites' "$file" 2>/dev/null |
    awk '{print tolower($NF)}' | sort -u)
  for word in $words; do
    n=""
    case "${word#twenty-}" in
      one) n=1 ;; two) n=2 ;; three) n=3 ;; four) n=4 ;; five) n=5 ;;
      six) n=6 ;; seven) n=7 ;; eight) n=8 ;; nine) n=9 ;; ten) n=10 ;;
    esac
    case "$word" in twenty-*) n=$((n + 20)) ;; esac
    [ -z "$n" ] && continue
    [ "$n" = "$suites" ] || bad "$file says \"$word suites\", verify-deploy runs $suites"
  done
  for claim in $(grep -oE 'across [0-9]+ suites|[0-9]+ suites, one verdict' "$file" 2>/dev/null | grep -oE '[0-9]+' | sort -u); do
    [ "$claim" = "$suites" ] || bad "$file claims $claim suites, verify-deploy runs $suites"
  done
done

# --- the probe count --------------------------------------------------------------------------
probes=$(ls scripts/probes/*.sh scripts/probes/*.mjs 2>/dev/null | wc -l | tr -d ' ')
echo "probes: $probes"
for file in $(living); do
  for claim in $(grep -oE '\b[0-9]+ probes\b' "$file" 2>/dev/null | grep -oE '[0-9]+' | sort -u); do
    [ "$claim" = "$probes" ] || bad "$file claims $claim probes, there are $probes"
  done
done

if [ "$fail" -eq 0 ]; then echo "DOC NUMBERS AGREE"; fi
exit "$fail"
