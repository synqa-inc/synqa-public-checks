#!/bin/sh
# The one check command for this repo: run it before every push.
# It runs the Synqa safety and AI review tests and, when zizmor is installed,
# checks the workflow and action files with it. CI runs this same script.
set -eu
cd "$(dirname "$0")/.."

zizmor_bin="${ZIZMOR_BIN:-$(command -v zizmor || true)}"
if [ -n "$zizmor_bin" ]; then
  # The tests that run the real zizmor read ZIZMOR_BIN too.
  export ZIZMOR_BIN="$zizmor_bin"
  echo "Checking workflows with zizmor"
  "$zizmor_bin" --offline .github/workflows .github/actions/safety/action.yml .github/actions/ai-review/action.yml
else
  echo "UNAVAILABLE: zizmor is not installed, so the workflow check was skipped (CI runs it)"
fi

echo "Running the Synqa safety tests"
python3 -m unittest discover -s .github/actions/safety -q
echo "Running the AI review tests"
python3 -m unittest discover -s .github/actions/ai-review -q
