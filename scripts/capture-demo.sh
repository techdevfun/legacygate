#!/usr/bin/env bash
# Capture a real transcript from live CLI runs against the synthetic
# examples in examples/. Never hand-edit the output.
set -u
cd "$(dirname "$0")/.."
npm run build >/dev/null
out="demo/transcript.txt"
: > "$out"
run() {
  printf '$ node dist/cli.js' >> "$out"
  for arg in "$@"; do printf ' %s' "$arg" >> "$out"; done
  printf '\n' >> "$out"
  node dist/cli.js "$@" >> "$out" 2>&1
  echo "exit: $?" >> "$out"
  echo "" >> "$out"
}
echo "# legacygate 0.1.0 - is your legacy estate measured, or just old?" >> "$out"
echo "# fixtures are synthetic (examples/): invented systems, no real data" >> "$out"
echo "" >> "$out"
run scan examples/hmrc-shape --today 2026-12-19
run inventory examples/mixed --today 2026-12-19
run scan examples/clean --today 2026-12-19
wc -l "$out"
