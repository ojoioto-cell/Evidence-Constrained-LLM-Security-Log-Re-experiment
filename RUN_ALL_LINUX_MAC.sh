#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

if [[ -n "${VIRTUAL_ENV:-}" ]]; then
  echo "NOTICE: active virtual environment is ignored: $VIRTUAL_ENV" >&2
  unset VIRTUAL_ENV
fi
unset PYTHONHOME PYTHONPATH PYTHONNOUSERSITE 2>/dev/null || true

if [[ -n "${SYSTEM_PYTHON:-}" ]]; then
  PY="$SYSTEM_PYTHON"
elif [[ "$(uname -s)" == "Linux" && -x /usr/bin/python3 ]]; then
  PY=/usr/bin/python3
elif command -v python3 >/dev/null 2>&1; then
  PY="$(command -v python3)"
else
  echo "ERROR: Python 3 is unavailable." >&2
  exit 1
fi

"$PY" scripts/check_runtime.py --dependencies-only --require-system-python --quiet || {
  echo "ERROR: VM system-Python dependencies are not ready." >&2
  echo "Run first: ./ALL_IN_ONE_UBUNTU.sh" >&2
  exit 1
}

"$PY" scripts/run_workflow.py all-providers --confirm "$@"
printf '\nComplete: results/results_upload_bundle.zip\n'
printf 'Complete: results/final_results_upload.csv\n'
