#!/usr/bin/env bash
#
# Apply the rustfmt patch a failed rust.yml run produced, without remembering the run id.
#
#   bash scripts/fix-rustfmt.sh            # newest rust run for HEAD
#   bash scripts/fix-rustfmt.sh 47997816557
#
# Why this exists: there is no local Rust toolchain, so formatting can only be produced by CI.
# When `check (fmt + clippy)` fails, the run it failed in has already uploaded a `rustfmt-patch`
# artifact — fetch it and apply it. Four consecutive rounds were spent doing this by hand.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

run="${1:-}"
if [ -z "$run" ]; then
  head=$(git rev-parse HEAD)
  # jq through gh, not python: this runs on a Windows checkout where the interpreter is python,
  # and a helper that works on one machine is a helper nobody uses.
  run=$(gh run list -R Lincube-org/monaca --workflow rust.yml --limit 20 --json databaseId,headSha \
    --jq ".[] | select(.headSha==\"$head\") | .databaseId" | head -1)
  if [ -z "$run" ]; then
    echo "no rust.yml run found for $head; push first, then run this again" >&2
    exit 1
  fi
fi

echo "applying the rustfmt patch from run $run"
exec bun run fetch:native --run "$run" --fmt